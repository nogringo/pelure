import NetworkExtension

extension NEAppProxyFlow {
    func refuse() {
        let error = NSError(domain: NEAppProxyErrorDomain, code: NEAppProxyFlowError.refused.rawValue)
        closeReadWithError(error)
        closeWriteWithError(error)
    }
}
