import Foundation
import Darwin

// A plain TCP socket cannot silently inherit a system proxy when testing utun.
func tunRequest(_ url: URL) -> String {
    guard let host = url.host else { return "bad host" }
    var hints = addrinfo()
    hints.ai_family = AF_INET
    hints.ai_socktype = SOCK_STREAM
    var result: UnsafeMutablePointer<addrinfo>?
    guard getaddrinfo(host, "80", &hints, &result) == 0, let entry = result else { return "DNS error" }
    defer { freeaddrinfo(entry) }
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else { return "socket error" }
    defer { close(fd) }
    guard connect(fd, entry.pointee.ai_addr, entry.pointee.ai_addrlen) == 0 else { return "connect error" }
    let message = "GET /?"+(url.query ?? "")+" HTTP/1.1\r\nHost: "+host+"\r\nConnection: close\r\n\r\n"
    let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: false)
    do {
        try handle.write(contentsOf: Data(message.utf8))
        let response = String(decoding: try handle.readToEnd() ?? Data(), as: UTF8.self)
        guard response.hasPrefix("HTTP/1.1 200"), response.contains("Example Domain") else { return "bad response" }
        return response.contains("X-Route-Test: proxy") ? "proxy" : "direct"
    } catch { return "I/O error" }
}

let args = CommandLine.arguments
let config = URLSessionConfiguration.ephemeral
if args[1] == "manual" {
    config.connectionProxyDictionary = [
        "HTTPEnable": 1, "HTTPProxy": "127.0.0.1", "HTTPPort": Int(args[2])!
    ]
} else if args[1] == "tun" {
    print(tunRequest(URL(string: args[3])!))
    exit(0)
}
let request = URLRequest(url: URL(string: args[3])!, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 7)
let barrier = DispatchSemaphore(value: 0)
URLSession(configuration: config).dataTask(with: request) { data, response, error in
    if let http = response as? HTTPURLResponse, http.statusCode == 200,
       let data, String(decoding: data, as: UTF8.self).contains("Example Domain") {
        print(http.value(forHTTPHeaderField: "X-Route-Test") ?? "direct")
    } else {
        print(error?.localizedDescription ?? "bad-response")
    }
    barrier.signal()
}.resume()
_ = barrier.wait(timeout: .now() + 9)
