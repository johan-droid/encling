package app.encling

import app.encling.auth.AuthManager
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Regression tests for the OAuth redirect matching in MainActivity.handleOAuthIntent.
 * The old check `scheme == "app.encling" || host == "encling.app"` accepted spoofed
 * callbacks such as `evil://encling.app/auth/callback` or `http://encling.app/...`.
 */
class AuthRedirectTest {
    @Test
    fun acceptsExactlyTheRegisteredIntentFilterPairs() {
        assertTrue(AuthManager.isAuthCallback("app.encling", "auth"))
        assertTrue(AuthManager.isAuthCallback("https", "encling.app"))
    }

    @Test
    fun rejectsSpoofedSchemesAndHosts() {
        assertFalse(AuthManager.isAuthCallback("evil", "encling.app"))
        assertFalse(AuthManager.isAuthCallback("http", "encling.app"))
        assertFalse(AuthManager.isAuthCallback("app.encling", "evil"))
        assertFalse(AuthManager.isAuthCallback("https", "encling.app.evil.com"))
        assertFalse(AuthManager.isAuthCallback("app.encling", "encling.app"))
    }

    @Test
    fun rejectsMissingComponents() {
        assertFalse(AuthManager.isAuthCallback(null, "encling.app"))
        assertFalse(AuthManager.isAuthCallback("app.encling", null))
        assertFalse(AuthManager.isAuthCallback(null, null))
    }
}
