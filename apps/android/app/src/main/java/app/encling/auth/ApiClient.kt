package app.encling.auth

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject

data class TokenResponse(val accessToken: String, val refreshToken: String, val expiresIn: Int)
data class NodeInfo(val id: String, val region: String, val load: Double, val healthy: Boolean)
data class SessionConfig(
    val address: String,
    val dns: String,
    val peerPublicKey: String,
    val endpoint: String,
    val allowedIps: List<String>,
    val keepalive: Int,
    val expiresAt: String
) {
    companion object {
        /**
         * The API returns `dns` as an array; every server (IPv4 and IPv6) must be kept.
         * WireGuard's `DNS =` directive accepts a comma-separated list, which the
         * wireguard-android backend applies to the VpnService resolver.
         */
        fun formatDnsServers(servers: List<String>): String =
            servers.map { it.trim() }
                .filter { it.isNotEmpty() }
                .distinct()
                .joinToString(", ")
    }
}

class ApiException(val httpStatus: Int, val code: String, override val message: String) : Exception(message)

class ApiClient(private val baseUrl: String = "https://api.encling.app") {
    private val http = OkHttpClient()
    private val jsonMedia = "application/json; charset=utf-8".toMediaType()

    suspend fun exchangeCode(code: String, verifier: String): Result<TokenResponse> =
        postJson("/v1/auth/token", JSONObject().apply {
            put("code", code)
            put("verifier", verifier)
        }, null) { obj ->
            TokenResponse(
                obj.getString("accessToken"),
                obj.getString("refreshToken"),
                obj.getInt("expiresIn")
            )
        }

    suspend fun refreshToken(refreshToken: String, deviceId: String?): Result<TokenResponse> =
        postJson("/v1/auth/refresh", JSONObject().apply {
            put("refreshToken", refreshToken)
            if (!deviceId.isNullOrBlank()) put("deviceId", deviceId)
        }, null) { obj ->
            TokenResponse(
                obj.getString("accessToken"),
                obj.getString("refreshToken"),
                obj.getInt("expiresIn")
            )
        }

    suspend fun registerDevice(accessToken: String, publicKey: String): Result<String> =
        postJson("/v1/devices", JSONObject().apply {
            put("publicKey", publicKey)
            put("platform", "android")
        }, accessToken) { obj -> obj.getString("id") }

    suspend fun deleteDevice(accessToken: String, deviceId: String): Result<Unit> =
        withContext(Dispatchers.IO) {
            val req = Request.Builder()
                .url("$baseUrl/v1/devices/$deviceId")
                .delete()
                .header("Authorization", "Bearer $accessToken")
                .build()
            execute(req) { }
        }

    suspend fun listNodes(accessToken: String): Result<List<NodeInfo>> =
        withContext(Dispatchers.IO) {
            val req = Request.Builder()
                .url("$baseUrl/v1/nodes")
                .get()
                .header("Authorization", "Bearer $accessToken")
                .build()
            execute(req) { obj ->
                val arr = obj.getJSONArray("nodes")
                List(arr.length()) { i ->
                    val n = arr.getJSONObject(i)
                    NodeInfo(
                        n.getString("id"),
                        n.getString("region"),
                        n.getDouble("load"),
                        n.getBoolean("healthy")
                    )
                }
            }
        }

    suspend fun createSession(accessToken: String, deviceId: String, nodeId: String): Result<SessionConfig> =
        postJson("/v1/sessions", JSONObject().apply {
            put("deviceId", deviceId)
            put("nodeId", nodeId)
        }, accessToken) { obj ->
            val peer = obj.getJSONObject("peer")
            val allowed = peer.getJSONArray("allowedIps")
            val dnsArr = obj.getJSONArray("dns")
            SessionConfig(
                address = obj.getJSONArray("address").getString(0),
                // Keep every DNS server from the array (IPv4 + IPv6), not only the first.
                dns = SessionConfig.formatDnsServers(List(dnsArr.length()) { dnsArr.getString(it) }),
                peerPublicKey = peer.getString("publicKey"),
                endpoint = peer.getString("endpoint"),
                allowedIps = List(allowed.length()) { idx -> allowed.getString(idx) },
                keepalive = peer.getInt("keepalive"),
                expiresAt = obj.getString("expiresAt")
            )
        }

    private suspend fun <T> postJson(
        path: String,
        body: JSONObject,
        accessToken: String?,
        parser: (JSONObject) -> T
    ): Result<T> = withContext(Dispatchers.IO) {
        val builder = Request.Builder()
            .url("$baseUrl$path")
            .post(body.toString().toRequestBody(jsonMedia))
        if (accessToken != null) {
            builder.header("Authorization", "Bearer $accessToken")
        }
        execute(builder.build(), parser)
    }

    private fun <T> execute(req: Request, parser: (JSONObject) -> T): Result<T> {
        return try {
            http.newCall(req).execute().use { res ->
                val raw = res.body?.string().orEmpty()
                val json = if (raw.isNotBlank()) JSONObject(raw) else JSONObject()
                if (!res.isSuccessful) {
                    val err = json.optJSONObject("error")
                    val code = err?.optString("code", "bad_request") ?: "bad_request"
                    val msg = err?.optString("message", "Request failed (${res.code})")
                        ?: "Request failed (${res.code})"
                    Result.failure(ApiException(res.code, code, msg))
                } else {
                    Result.success(parser(json))
                }
            }
        } catch (e: Exception) {
            Result.failure(e)
        }
    }
}
