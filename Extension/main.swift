import Foundation
import NetworkExtension

signal(SIGPIPE, SIG_IGN)
let statusListener = ProxyStatusListener(listener: NSXPCListener(machServiceName: ProxyStatus.machServiceName)) {
    Router.shared.isRouting
}
autoreleasepool { NEProvider.startSystemExtensionMode() }
dispatchMain()
