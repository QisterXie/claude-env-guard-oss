package io.github.qisterxie.claudeenvguard

import android.annotation.SuppressLint
import android.content.Context
import android.os.Handler
import android.os.Looper
import android.webkit.JavascriptInterface
import android.webkit.WebSettings
import android.webkit.WebView
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.regex.Pattern
import kotlin.coroutines.resume
import kotlinx.coroutines.suspendCancellableCoroutine

object WebRtcProbe {
    private val ipv4Regex = Pattern.compile("""\b(\d{1,3}(?:\.\d{1,3}){3})\b""")
    private val mdnsRegex = Pattern.compile("""\b([a-f0-9-]+\.local)\b""", Pattern.CASE_INSENSITIVE)

    @SuppressLint("SetJavaScriptEnabled", "JavascriptInterface")
    suspend fun probe(context: Context, timeoutMs: Long = 4500L): WebRtcProbeResult =
        suspendCancellableCoroutine { cont ->
            val mainHandler = Handler(Looper.getMainLooper())
            mainHandler.post {
                val publicIps = ConcurrentHashMap.newKeySet<String>()
                val localIps = ConcurrentHashMap.newKeySet<String>()
                val mdnsHosts = ConcurrentHashMap.newKeySet<String>()
                val finished = AtomicBoolean(false)
                var webView: WebView? = null

                fun finish(supported: Boolean, err: String? = null) {
                    if (!finished.compareAndSet(false, true)) return
                    mainHandler.post {
                        try {
                            webView?.stopLoading()
                            webView?.removeAllViews()
                            webView?.destroy()
                        } catch (_: Exception) {
                        }
                        webView = null
                    }
                    if (cont.isActive) {
                        cont.resume(
                            WebRtcProbeResult(
                                supported = supported,
                                publicIps = publicIps.toSet(),
                                localIps = localIps.toSet(),
                                mdnsHosts = mdnsHosts.toSet(),
                                error = err,
                            ),
                        )
                    }
                }

                val timeoutRunnable = Runnable { finish(supported = true) }
                mainHandler.postDelayed(timeoutRunnable, timeoutMs)

                try {
                    val wv = WebView(context)
                    webView = wv
                    wv.settings.javaScriptEnabled = true
                    wv.settings.cacheMode = WebSettings.LOAD_NO_CACHE

                    val bridge = object {
                        @JavascriptInterface
                        fun onCandidate(candidate: String?, candType: String?) {
                            if (candidate.isNullOrBlank()) return
                            val mdns = mdnsRegex.matcher(candidate)
                            if (mdns.find()) {
                                mdns.group(1)?.let { mdnsHosts.add(it) }
                            }
                            val m = ipv4Regex.matcher(candidate)
                            if (m.find()) {
                                val ip = m.group(1) ?: return
                                if (ip == "0.0.0.0" || ip == "127.0.0.1") return
                                if (candType == "host" || EnvPolicies.isPrivateIpv4(ip)) {
                                    localIps.add(ip)
                                } else {
                                    publicIps.add(ip)
                                }
                            }
                        }

                        @JavascriptInterface
                        fun onComplete(supportedFlag: Boolean, errorText: String?) {
                            mainHandler.removeCallbacks(timeoutRunnable)
                            finish(supported = supportedFlag, err = errorText)
                        }
                    }

                    wv.addJavascriptInterface(bridge, "ClaudeGuardBridge")
                    val html = """
                        <!doctype html>
                        <html><body><script>
                        (function() {
                          var PC = window.RTCPeerConnection || window.webkitRTCPeerConnection;
                          if (!PC) {
                            ClaudeGuardBridge.onComplete(false, 'WebRTC unavailable');
                            return;
                          }
                          try {
                            var pc = new PC({ iceServers: [{ urls: 'stun:stun.l.google.com:19302' }] });
                            pc.createDataChannel('probe');
                            pc.onicecandidate = function(ev) {
                              if (!ev || !ev.candidate) {
                                try { pc.close(); } catch (e) {}
                                ClaudeGuardBridge.onComplete(true, null);
                                return;
                              }
                              var c = ev.candidate.candidate || '';
                              var m = /\btyp\s+(host|srflx|relay|prflx)\b/.exec(c);
                              ClaudeGuardBridge.onCandidate(c, m ? m[1] : 'unknown');
                            };
                            pc.createOffer().then(function(offer) {
                              return pc.setLocalDescription(offer);
                            }).catch(function(err) {
                              ClaudeGuardBridge.onComplete(true, String(err));
                            });
                          } catch (err) {
                            ClaudeGuardBridge.onComplete(true, String(err));
                          }
                        })();
                        </script></body></html>
                    """.trimIndent()
                    wv.loadDataWithBaseURL("https://claude.ai/", html, "text/html", "utf-8", null)
                } catch (e: Exception) {
                    mainHandler.removeCallbacks(timeoutRunnable)
                    finish(supported = false, err = e.message ?: e.javaClass.simpleName)
                }

                cont.invokeOnCancellation {
                    mainHandler.removeCallbacks(timeoutRunnable)
                    mainHandler.post {
                        try {
                            webView?.destroy()
                        } catch (_: Exception) {
                        }
                        webView = null
                    }
                }
            }
        }
}
