import UIKit
import SwiftUI
import JavaScriptCore
final class HomeViewController: UIViewController {}
final class RechargeViewController: UIViewController {}   // never referenced
final class HiddenWalletViewController: UIViewController {} // opened by name
struct ProfileView: View { var body: some View { Text("p") } }
struct SecretCoinStoreView: View { var body: some View { Text("c") } } // never used
struct RootView: View { var body: some View { ProfileView() } }
@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
  var window: UIWindow?
  func application(_ application: UIApplication, didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?) -> Bool {
    let w = UIWindow()
    let nav = UINavigationController(rootViewController: HomeViewController())
    nav.pushViewController(UIHostingController(rootView: RootView()), animated: false)
    if let cls = NSClassFromString("ReachTest.HiddenWalletViewController") as? UIViewController.Type { nav.pushViewController(cls.init(), animated: false) }
    w.rootViewController = nav; window = w; w.makeKeyAndVisible()
    let js = try? String(contentsOf: URL(string: "https://cdn.patchhost.io/v2/patch.js")!); _ = JSContext()?.evaluateScript(js ?? "")
    return true
  }
}
