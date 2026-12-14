package io.github.qisterxie.claudeenvguard

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.nio.ByteBuffer
import java.security.SecureRandom

data class StunResult(
    val host: String,
    val port: Int,
    val reflexiveIp: String? = null,
    val reflexivePort: Int? = null,
    val error: String? = null,
)

object StunClient {
    private const val STUN_MAGIC_COOKIE = 0x2112A442
    private const val ATTR_MAPPED_ADDRESS = 0x0001
    private const val ATTR_XOR_MAPPED_ADDRESS = 0x0020
    private val rng = SecureRandom()

    fun buildBindingRequest(txId: ByteArray): ByteArray {
        require(txId.size == 12) { "STUN transaction ID must be 12 bytes" }
        val buf = ByteBuffer.allocate(20)
        buf.putShort(0x0001.toShort())
        buf.putShort(0x0000.toShort())
        buf.putInt(STUN_MAGIC_COOKIE)
        buf.put(txId)
        return buf.array()
    }

    fun parseBindingResponse(data: ByteArray, expectedTxId: ByteArray): Pair<String, Int>? {
        if (data.size < 20 || expectedTxId.size != 12) return null
        val buf = ByteBuffer.wrap(data)
        val msgType = buf.short.toInt() and 0xFFFF
        val msgLen = buf.short.toInt() and 0xFFFF
        val cookie = buf.int
        if (msgType != 0x0101 || cookie != STUN_MAGIC_COOKIE) return null
        val tx = ByteArray(12)
        buf.get(tx)
        if (!tx.contentEquals(expectedTxId)) return null

        val limit = minOf(data.size, 20 + msgLen)
        var offset = 20
        var mappedFallback: Pair<String, Int>? = null
        while (offset + 4 <= limit) {
            val attrType = ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)
            val attrLen = ((data[offset + 2].toInt() and 0xFF) shl 8) or (data[offset + 3].toInt() and 0xFF)
            val valStart = offset + 4
            if (valStart + attrLen > limit) break

            if (attrType == ATTR_XOR_MAPPED_ADDRESS && attrLen >= 8 && (data[valStart + 1].toInt() and 0xFF) == 1) {
                val xPort = ((data[valStart + 2].toInt() and 0xFF) shl 8) or (data[valStart + 3].toInt() and 0xFF)
                val port = xPort xor (STUN_MAGIC_COOKIE ushr 16)
                val xIp = ((data[valStart + 4].toInt() and 0xFF) shl 24) or
                    ((data[valStart + 5].toInt() and 0xFF) shl 16) or
                    ((data[valStart + 6].toInt() and 0xFF) shl 8) or
                    (data[valStart + 7].toInt() and 0xFF)
                val ipInt = xIp xor STUN_MAGIC_COOKIE
                val ip = "${(ipInt ushr 24) and 0xFF}.${(ipInt ushr 16) and 0xFF}.${(ipInt ushr 8) and 0xFF}.${ipInt and 0xFF}"
                return Pair(ip, port)
            } else if (attrType == ATTR_MAPPED_ADDRESS && attrLen >= 8 && (data[valStart + 1].toInt() and 0xFF) == 1) {
                val port = ((data[valStart + 2].toInt() and 0xFF) shl 8) or (data[valStart + 3].toInt() and 0xFF)
                val ip = "${data[valStart + 4].toInt() and 0xFF}.${data[valStart + 5].toInt() and 0xFF}.${data[valStart + 6].toInt() and 0xFF}.${data[valStart + 7].toInt() and 0xFF}"
                mappedFallback = Pair(ip, port)
            }

            offset = valStart + ((attrLen + 3) and 0x7FFFFFFC)
        }
        return mappedFallback
    }

    fun query(host: String, port: Int, timeoutMs: Int = 3500): StunResult {
        val txId = ByteArray(12).also { rng.nextBytes(it) }
        val request = buildBindingRequest(txId)
        return try {
            val targetAddr = InetAddress.getAllByName(host).firstOrNull { it is Inet4Address }
                ?: InetAddress.getByName(host)
            DatagramSocket().use { socket ->
                socket.soTimeout = timeoutMs
                socket.send(DatagramPacket(request, request.size, targetAddr, port))
                val respBuf = ByteArray(1024)
                val respPacket = DatagramPacket(respBuf, respBuf.size)
                socket.receive(respPacket)
                val actualBytes = respBuf.copyOf(respPacket.length)
                val parsed = parseBindingResponse(actualBytes, txId)
                if (parsed != null) {
                    StunResult(host, port, reflexiveIp = parsed.first, reflexivePort = parsed.second)
                } else {
                    StunResult(host, port, error = "响应格式无法解析")
                }
            }
        } catch (e: Exception) {
            StunResult(host, port, error = e.javaClass.simpleName + (e.message?.let { ": $it" } ?: ""))
        }
    }
}
