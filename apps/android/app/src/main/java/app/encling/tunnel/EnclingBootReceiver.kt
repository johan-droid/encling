package app.encling.tunnel

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import app.encling.auth.KeyStoreCrypto
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

class EnclingBootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action ?: return
        if (action != Intent.ACTION_BOOT_COMPLETED && action != Intent.ACTION_MY_PACKAGE_REPLACED) {
            return
        }
        val pendingResult = goAsync()
        CoroutineScope(Dispatchers.IO).launch {
            try {
                val crypto = KeyStoreCrypto(context.applicationContext)
                val tunnel = EnclingTunnel(context.applicationContext, crypto)
                tunnel.restoreIfRunningOrRecover()
            } finally {
                pendingResult.finish()
            }
        }
    }
}
