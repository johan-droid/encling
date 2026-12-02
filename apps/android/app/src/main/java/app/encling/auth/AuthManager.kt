package app.encling.auth

import android.content.Context
import android.net.Uri
import android.util.Base64
import androidx.browser.customtabs.CustomTabsIntent
import java.security.MessageDigest
import java.security.SecureRandom

class AuthManager(
    private val context: Context,
    private val crypto: KeyStoreCrypto,
    private val baseUrl: String = "https://api.encling.app"
) {
    private val redirectUri = "app.encling://auth/callback"

    fun isSignedIn(): Boolean = crypto.getDecrypted("refresh_token") != null

    fun getAccessToken(): String? = crypto.getPlain("access_token")

    fun getDeviceId(): String? = crypto.getPlain("device_id")

    fun setDeviceId(deviceId: String) {
        crypto.putPlain("device_id", deviceId)
    }

    fun startOAuth(provider: String, inviteCode: String?) {
        val random = ByteArray(32)
        SecureRandom().nextBytes(random)
        val verifier = Base64.encodeToString(
            random,
            Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING
        )
        // Persist PKCE verifier encrypted in Keystore so process death during Custom Tabs does not break sign-in.
        crypto.putEncrypted("pending_pkce_verifier", verifier)

        val digest = MessageDigest.getInstance("SHA-256")
            .digest(verifier.toByteArray(Charsets.US_ASCII))
        val challenge = Base64.encodeToString(
            digest,
            Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING
        )

        val uriBuilder = Uri.parse("$baseUrl/v1/auth/$provider/start")
            .buildUpon()
            .appendQueryParameter("challenge", challenge)
            .appendQueryParameter("redirect", redirectUri)
        if (!inviteCode.isNullOrBlank()) {
            uriBuilder.appendQueryParameter("invite", inviteCode.trim())
        }

        val customTabs = CustomTabsIntent.Builder().build()
        customTabs.launchUrl(context, uriBuilder.build())
    }

    suspend fun handleCallback(uri: Uri, apiClient: ApiClient): Result<Unit> {
        val code = uri.getQueryParameter("code")
            ?: return Result.failure(IllegalArgumentException("Missing authorization code"))
        val verifier = crypto.getDecrypted("pending_pkce_verifier")?.takeIf { it.isNotBlank() }
            ?: return Result.failure(IllegalStateException("No pending PKCE verifier"))
        crypto.remove("pending_pkce_verifier")

        return apiClient.exchangeCode(code, verifier).map { tokens ->
            crypto.putPlain("access_token", tokens.accessToken)
            crypto.putEncrypted("refresh_token", tokens.refreshToken)
        }
    }

    suspend fun refreshSession(apiClient: ApiClient): Result<String> {
        val refreshToken = crypto.getDecrypted("refresh_token")
            ?: return Result.failure(IllegalStateException("Signed out"))
        return apiClient.refreshToken(refreshToken, getDeviceId()).map { tokens ->
            crypto.putPlain("access_token", tokens.accessToken)
            crypto.putEncrypted("refresh_token", tokens.refreshToken)
            tokens.accessToken
        }.onFailure { err ->
            if (err is ApiException && (err.code == "invalid_refresh" || err.code == "account_suspended")) {
                signOut()
            }
        }
    }

    fun signOut() {
        crypto.clearAll()
    }
}
