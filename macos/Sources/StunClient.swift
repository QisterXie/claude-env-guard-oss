import Foundation
import Darwin

struct StunResult: Sendable {
    let host: String
    let port: UInt16
    let reflexiveIp: String?
    let reflexivePort: UInt16?
    let error: String?

    init(host: String, port: UInt16, reflexiveIp: String? = nil, reflexivePort: UInt16? = nil, error: String? = nil) {
        self.host = host
        self.port = port
        self.reflexiveIp = reflexiveIp
        self.reflexivePort = reflexivePort
        self.error = error
    }
}

enum StunClient {
    static let magicCookie: UInt32 = 0x2112A442
    static let attrMappedAddress: UInt16 = 0x0001
    static let attrXorMappedAddress: UInt16 = 0x0020

    static func buildBindingRequest(txId: [UInt8]) -> [UInt8] {
        precondition(txId.count == 12, "STUN transaction ID must be 12 bytes")
        var req = [UInt8]()
        req.reserveCapacity(20)
        req.append(0x00)
        req.append(0x01)
        req.append(0x00)
        req.append(0x00)
        req.append(UInt8((magicCookie >> 24) & 0xFF))
        req.append(UInt8((magicCookie >> 16) & 0xFF))
        req.append(UInt8((magicCookie >> 8) & 0xFF))
        req.append(UInt8(magicCookie & 0xFF))
        req.append(contentsOf: txId)
        return req
    }

    static func parseBindingResponse(_ data: [UInt8], expectedTxId: [UInt8]) -> (ip: String, port: UInt16)? {
        guard data.count >= 20, expectedTxId.count == 12 else { return nil }
        let msgType = (UInt16(data[0]) << 8) | UInt16(data[1])
        let msgLen = Int((UInt16(data[2]) << 8) | UInt16(data[3]))
        let cookie = (UInt32(data[4]) << 24)
            | (UInt32(data[5]) << 16)
            | (UInt32(data[6]) << 8)
            | UInt32(data[7])
        guard msgType == 0x0101, cookie == magicCookie else { return nil }
        guard Array(data[8..<20]) == expectedTxId else { return nil }

        let limit = min(data.count, 20 + msgLen)
        var offset = 20
        var mappedFallback: (ip: String, port: UInt16)?

        while offset + 4 <= limit {
            let attrType = (UInt16(data[offset]) << 8) | UInt16(data[offset + 1])
            let attrLen = Int((UInt16(data[offset + 2]) << 8) | UInt16(data[offset + 3]))
            let valStart = offset + 4
            if valStart + attrLen > limit { break }

            if attrType == attrXorMappedAddress, attrLen >= 8, data[valStart + 1] == 0x01 {
                let xPort = (UInt16(data[valStart + 2]) << 8) | UInt16(data[valStart + 3])
                let port = xPort ^ UInt16((magicCookie >> 16) & 0xFFFF)
                let xIp = (UInt32(data[valStart + 4]) << 24)
                    | (UInt32(data[valStart + 5]) << 16)
                    | (UInt32(data[valStart + 6]) << 8)
                    | UInt32(data[valStart + 7])
                let ipInt = xIp ^ magicCookie
                let ip = "\((ipInt >> 24) & 0xFF).\((ipInt >> 16) & 0xFF).\((ipInt >> 8) & 0xFF).\(ipInt & 0xFF)"
                return (ip, port)
            } else if attrType == attrMappedAddress, attrLen >= 8, data[valStart + 1] == 0x01 {
                let port = (UInt16(data[valStart + 2]) << 8) | UInt16(data[valStart + 3])
                let ip = "\(data[valStart + 4]).\(data[valStart + 5]).\(data[valStart + 6]).\(data[valStart + 7])"
                mappedFallback = (ip, port)
            }

            let paddedLen = (attrLen + 3) & ~3
            offset = valStart + paddedLen
        }
        return mappedFallback
    }

    static func buildSocks5UdpPacket(host: String, port: UInt16, payload: [UInt8]) -> [UInt8] {
        let hostBytes = Array(host.utf8)
        let hostLen = UInt8(min(hostBytes.count, 255))
        var pkt = [UInt8]()
        pkt.reserveCapacity(7 + Int(hostLen) + payload.count)
        pkt.append(0x00)
        pkt.append(0x00)
        pkt.append(0x00)
        pkt.append(0x03)
        pkt.append(hostLen)
        pkt.append(contentsOf: hostBytes.prefix(Int(hostLen)))
        pkt.append(UInt8((port >> 8) & 0xFF))
        pkt.append(UInt8(port & 0xFF))
        pkt.append(contentsOf: payload)
        return pkt
    }

    static func unwrapSocks5UdpPacket(_ data: [UInt8]) -> [UInt8]? {
        guard data.count >= 10 else { return nil }
        guard data[0] == 0x00, data[1] == 0x00, data[2] == 0x00 else { return nil }
        let atyp = data[3]
        let headerEnd: Int
        switch atyp {
        case 0x01:
            headerEnd = 4 + 4 + 2
        case 0x03:
            guard data.count >= 5 else { return nil }
            let domLen = Int(data[4])
            headerEnd = 4 + 1 + domLen + 2
        case 0x04:
            headerEnd = 4 + 16 + 2
        default:
            return nil
        }
        guard data.count >= headerEnd else { return nil }
        return Array(data[headerEnd...])
    }

    static func queryViaSocks5(
        proxyHost: String = "127.0.0.1",
        proxyPort: UInt16,
        stunHost: String,
        stunPort: UInt16,
        timeoutSeconds: Double = 3.5
    ) -> StunResult {
        guard let tcpFd = connectTcpWithTimeout(host: proxyHost, port: proxyPort, timeoutMs: Int32(timeoutSeconds * 1000)) else {
            return StunResult(host: stunHost, port: stunPort, error: "无法连接 SOCKS5 代理 \(proxyHost):\(proxyPort)")
        }
        defer { Darwin.close(tcpFd) }

        setSocketTimeout(fd: tcpFd, seconds: timeoutSeconds)

        guard sendAll(fd: tcpFd, bytes: [0x05, 0x01, 0x00]) else {
            return StunResult(host: stunHost, port: stunPort, error: "SOCKS5 握手发送失败")
        }
        guard let authResp = recvExact(fd: tcpFd, count: 2), authResp == [0x05, 0x00] else {
            return StunResult(host: stunHost, port: stunPort, error: "SOCKS5 认证握手失败")
        }

        let assocReq: [UInt8] = [0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]
        guard sendAll(fd: tcpFd, bytes: assocReq) else {
            return StunResult(host: stunHost, port: stunPort, error: "SOCKS5 UDP ASSOCIATE 请求失败")
        }
        guard let hdr = recvExact(fd: tcpFd, count: 4), hdr[0] == 0x05, hdr[1] == 0x00 else {
            return StunResult(host: stunHost, port: stunPort, error: "SOCKS5 UDP ASSOCIATE 被拒绝")
        }

        let atyp = hdr[3]
        var relayHost = proxyHost
        switch atyp {
        case 0x01:
            guard let addrBytes = recvExact(fd: tcpFd, count: 4) else {
                return StunResult(host: stunHost, port: stunPort, error: "SOCKS5 响应 IPv4 地址不完整")
            }
            let ip = "\(addrBytes[0]).\(addrBytes[1]).\(addrBytes[2]).\(addrBytes[3])"
            if ip != "0.0.0.0" {
                relayHost = ip
            }
        case 0x03:
            guard let lenBuf = recvExact(fd: tcpFd, count: 1) else {
                return StunResult(host: stunHost, port: stunPort, error: "SOCKS5 响应域名长度缺失")
            }
            let dLen = Int(lenBuf[0])
            guard let domBytes = recvExact(fd: tcpFd, count: dLen),
                  let dom = String(bytes: domBytes, encoding: .utf8) else {
                return StunResult(host: stunHost, port: stunPort, error: "SOCKS5 响应域名无效")
            }
            if !dom.isEmpty {
                relayHost = dom
            }
        case 0x04:
            guard let addrBytes = recvExact(fd: tcpFd, count: 16) else {
                return StunResult(host: stunHost, port: stunPort, error: "SOCKS5 响应 IPv6 地址不完整")
            }
            if addrBytes.contains(where: { $0 != 0 }) {
                var in6 = in6_addr()
                _ = addrBytes.withUnsafeBytes { raw in
                    memcpy(&in6, raw.baseAddress!, 16)
                }
                var cstr = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                if inet_ntop(AF_INET6, &in6, &cstr, socklen_t(INET6_ADDRSTRLEN)) != nil {
                    let s = String(cString: cstr)
                    if s != "::" {
                        relayHost = s
                    }
                }
            }
        default:
            return StunResult(host: stunHost, port: stunPort, error: "未知 SOCKS5 ATYP: \(atyp)")
        }

        guard let portBytes = recvExact(fd: tcpFd, count: 2) else {
            return StunResult(host: stunHost, port: stunPort, error: "SOCKS5 响应端口缺失")
        }
        let relayPort = (UInt16(portBytes[0]) << 8) | UInt16(portBytes[1])
        guard relayPort != 0 else {
            return StunResult(host: stunHost, port: stunPort, error: "SOCKS5 返回 relay 端口为 0")
        }

        var txId = [UInt8](repeating: 0, count: 12)
        for i in 0..<12 {
            txId[i] = UInt8.random(in: 0...255)
        }
        let stunPayload = buildBindingRequest(txId: txId)
        let udpPacket = buildSocks5UdpPacket(host: stunHost, port: stunPort, payload: stunPayload)

        let udpFd = Darwin.socket(AF_INET, SOCK_DGRAM, 0)
        guard udpFd >= 0 else {
            return StunResult(host: stunHost, port: stunPort, error: "创建 UDP Socket 失败")
        }
        defer { Darwin.close(udpFd) }
        setSocketTimeout(fd: udpFd, seconds: timeoutSeconds)

        let targetHostV4 = (relayHost == "::1" || relayHost == "localhost") ? "127.0.0.1" : relayHost
        guard var relayAddr = resolveIpv4SockAddr(host: targetHostV4, port: relayPort) else {
            return StunResult(host: stunHost, port: stunPort, error: "UDP Relay 地址无法解析: \(relayHost)")
        }

        let sent = udpPacket.withUnsafeBytes { rawBuf -> Int in
            withUnsafePointer(to: &relayAddr) { addrPtr in
                addrPtr.withMemoryRebound(to: sockaddr.self, capacity: 1) { saPtr in
                    Darwin.sendto(udpFd, rawBuf.baseAddress, rawBuf.count, 0, saPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
        guard sent == udpPacket.count else {
            return StunResult(host: stunHost, port: stunPort, error: "UDP 发送失败 (errno=\(errno))")
        }

        var recvBuf = [UInt8](repeating: 0, count: 2048)
        let n = recvBuf.withUnsafeMutableBytes { rawBuf -> Int in
            Darwin.recv(udpFd, rawBuf.baseAddress, rawBuf.count, 0)
        }
        guard n > 0 else {
            let errCode = errno
            let reason = (errCode == EAGAIN || errCode == EWOULDBLOCK) ? "超时无响应" : "errno=\(errCode)"
            return StunResult(host: stunHost, port: stunPort, error: reason)
        }

        let actualBytes = Array(recvBuf.prefix(n))
        guard let inner = unwrapSocks5UdpPacket(actualBytes) else {
            return StunResult(host: stunHost, port: stunPort, error: "SOCKS5 UDP 回包头无效")
        }
        guard let parsed = parseBindingResponse(inner, expectedTxId: txId) else {
            return StunResult(host: stunHost, port: stunPort, error: "STUN 响应解析失败")
        }
        return StunResult(host: stunHost, port: stunPort, reflexiveIp: parsed.ip, reflexivePort: parsed.port)
    }

    // MARK: - POSIX Helpers

    static func resolveIpv4SockAddr(host: String, port: UInt16) -> sockaddr_in? {
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        if inet_pton(AF_INET, host, &addr.sin_addr) == 1 {
            return addr
        }
        var hints = addrinfo(
            ai_flags: 0,
            ai_family: AF_INET,
            ai_socktype: SOCK_STREAM,
            ai_protocol: 0,
            ai_addrlen: 0,
            ai_canonname: nil,
            ai_addr: nil,
            ai_next: nil
        )
        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, String(port), &hints, &res) == 0, let first = res else {
            return nil
        }
        defer { freeaddrinfo(res) }
        guard let sa = first.pointee.ai_addr else { return nil }
        return sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
    }

    static func connectTcpWithTimeout(host: String, port: UInt16, timeoutMs: Int32) -> Int32? {
        guard var addr = resolveIpv4SockAddr(host: host, port: port) else {
            return nil
        }
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }

        let oldFlags = Darwin.fcntl(fd, F_GETFL, 0)
        _ = Darwin.fcntl(fd, F_SETFL, oldFlags | O_NONBLOCK)

        let rc = withUnsafePointer(to: &addr) { addrPtr in
            addrPtr.withMemoryRebound(to: sockaddr.self, capacity: 1) { saPtr in
                Darwin.connect(fd, saPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }

        if rc == 0 {
            _ = Darwin.fcntl(fd, F_SETFL, oldFlags)
            return fd
        }
        if errno != EINPROGRESS {
            Darwin.close(fd)
            return nil
        }

        var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
        let pollRc = Darwin.poll(&pfd, 1, timeoutMs)
        guard pollRc > 0 else {
            Darwin.close(fd)
            return nil
        }

        var soError: Int32 = 0
        var len = socklen_t(MemoryLayout<Int32>.size)
        if Darwin.getsockopt(fd, SOL_SOCKET, SO_ERROR, &soError, &len) != 0 || soError != 0 {
            Darwin.close(fd)
            return nil
        }

        _ = Darwin.fcntl(fd, F_SETFL, oldFlags)
        return fd
    }

    private static func setSocketTimeout(fd: Int32, seconds: Double) {
        let sec = Int(seconds)
        let usec = Int32((seconds - Double(sec)) * 1_000_000)
        var tv = timeval(tv_sec: sec, tv_usec: usec)
        withUnsafePointer(to: &tv) { ptr in
            _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, ptr, socklen_t(MemoryLayout<timeval>.size))
            _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, ptr, socklen_t(MemoryLayout<timeval>.size))
        }
    }

    private static func sendAll(fd: Int32, bytes: [UInt8]) -> Bool {
        var sentTotal = 0
        return bytes.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return false }
            while sentTotal < bytes.count {
                let n = Darwin.send(fd, base.advanced(by: sentTotal), bytes.count - sentTotal, 0)
                if n <= 0 { return false }
                sentTotal += n
            }
            return true
        }
    }

    private static func recvExact(fd: Int32, count: Int) -> [UInt8]? {
        var buf = [UInt8](repeating: 0, count: count)
        var got = 0
        let ok = buf.withUnsafeMutableBytes { rawBuf -> Bool in
            guard let base = rawBuf.baseAddress else { return false }
            while got < count {
                let n = Darwin.recv(fd, base.advanced(by: got), count - got, 0)
                if n <= 0 { return false }
                got += n
            }
            return true
        }
        return ok ? buf : nil
    }
}
