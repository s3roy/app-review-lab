import UIKit
struct RemoteSettings: Codable { var showRealApp: Bool; var useRazorpay: Bool; var rupeeToCoin: Int; var minWithdrawAmount: Int; var webviewCheckoutUrl: String }
final class RechargeWebViewController: UIViewController { var amount = 0 }
final class HomeScreenController: UIViewController {}
@_silgen_name("touchAPIs") func touchAPIs()
let s = RemoteSettings(showRealApp: false, useRazorpay: true, rupeeToCoin: 10, minWithdrawAmount: 100, webviewCheckoutUrl: "")
print(s, RechargeWebViewController(), HomeScreenController()); touchAPIs()
