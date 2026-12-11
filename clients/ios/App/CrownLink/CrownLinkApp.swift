import SwiftUI

@main
struct CrownLinkApp: App {
    @State private var model = SessionModel()

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environment(model)
        }
    }
}
