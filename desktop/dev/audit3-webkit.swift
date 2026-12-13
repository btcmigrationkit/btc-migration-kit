// The window's page in a WKWebView, the web view of the macOS application, for what a Chrome cannot
// tell of it (audit3-locale.test.mjs). Loads the address given, runs the JavaScript of the file given
// as the body of an async function in the page (its argument `input` is the third argument's text),
// prints what it returns. The window is never shown and takes no focus. The language is the system's,
// or the one given after the arguments: -AppleLanguages "(fr-FR)" -AppleLocale fr_FR.
//
//   swiftc -O audit3-webkit.swift -o audit3-webkit
//   ./audit3-webkit http://127.0.0.1:PORT/ script.js '{"json":"for the script"}' [-AppleLanguages ...]
import Cocoa
import WebKit

final class Run: NSObject, WKNavigationDelegate {
  let view = WKWebView(frame: NSRect(x: 0, y: 0, width: 1280, height: 820))
  let script: String
  let input: String
  init(script: String, input: String) {
    self.script = script
    self.input = input
  }
  func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
    view.callAsyncJavaScript(script, arguments: ["input": input], in: nil, in: .page) { result in
      switch result {
      case .success(let value):
        print(value as? String ?? "null")
        exit(0)
      case .failure(let error):
        print("error: \(error)")
        exit(1)
      }
    }
  }
  func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
    print("error: the page did not load: \(error.localizedDescription)")
    exit(2)
  }
}

let arguments = CommandLine.arguments
guard arguments.count >= 4, let url = URL(string: arguments[1]), let script = try? String(contentsOfFile: arguments[2], encoding: .utf8) else {
  print("usage: audit3-webkit URL script.js INPUT")
  exit(2)
}
let app = NSApplication.shared
app.setActivationPolicy(.prohibited)
let run = Run(script: script, input: arguments[3])
let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1280, height: 820), styleMask: [.borderless], backing: .buffered, defer: false)
window.contentView = run.view
run.view.navigationDelegate = run
run.view.load(URLRequest(url: url))
DispatchQueue.main.asyncAfter(deadline: .now() + 90) {
  print("error: no answer after 90 s")
  exit(3)
}
app.run()
