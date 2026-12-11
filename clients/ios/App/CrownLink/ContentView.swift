import FFSPKit
import SwiftUI
import UniformTypeIdentifiers

struct ContentView: View {
    @Environment(SessionModel.self) private var model
    @State private var picking = false

    var body: some View {
        @Bindable var model = model
        NavigationStack {
            Form {
                Section("Computer") {
                    TextField("Wi-Fi address", text: $model.host)
                        .keyboardType(.numbersAndPunctuation)
                        .textInputAutocapitalization(.never)
                    TextField("Port", text: $model.port).keyboardType(.numberPad)
                    switch model.phase {
                    case .idle, .failed:
                        Button("Connect", action: model.connect)
                    case .connecting:
                        HStack { ProgressView(); Text("Connecting") }
                    case .confirming:
                        Button("Cancel", role: .cancel) { model.confirmLink(false) }
                    case .linked:
                        Button("Disconnect", role: .destructive, action: model.disconnect)
                    }
                    if case let .failed(message) = model.phase {
                        Text(message).font(.footnote).foregroundStyle(.red)
                    }
                }

                if let code = model.verificationCode {
                    Section("Pairing code") {
                        Text(code).font(.system(.largeTitle, design: .monospaced)).frame(maxWidth: .infinity)
                        if model.phase == .confirming {
                            Text("This is a computer you haven't paired with. Link only if it shows the same six digits, and say yes there too.")
                                .font(.footnote).foregroundStyle(.secondary)
                            Button("The codes match") { model.confirmLink(true) }
                            Button("They don't match", role: .destructive) { model.confirmLink(false) }
                        } else {
                            Text("Check that fileshare-linux shows the same six digits.").font(.footnote).foregroundStyle(.secondary)
                        }
                    }
                }

                if let offer = model.offer {
                    Section("Incoming file") {
                        Text("\(offer.name), \(ByteCountFormatter.string(fromByteCount: Int64(offer.length), countStyle: .file))")
                        Button("Accept") { model.answerOffer(true) }
                        Button("Decline", role: .destructive) { model.answerOffer(false) }
                    }
                }

                if !model.lanes.isEmpty {
                    Section("Lanes") {
                        ForEach(model.lanes) { lane in
                            HStack {
                                Image(systemName: lane.route == .wired ? "cable.connector" : "wifi")
                                Text("Lane \(lane.id)")
                                Spacer()
                                Text(lane.route.description).foregroundStyle(.secondary)
                                if let n = model.chunksPerLane[lane.id] { Text("\(n) chunks").monospacedDigit() }
                            }
                        }
                    }
                    Section {
                        Button("Send a file") { picking = true }
                        if let p = model.progress {
                            ProgressView(model.progressLabel, value: p)
                        }
                    }
                }

                if !model.paired.isEmpty {
                    Section("Paired computers") {
                        ForEach(model.paired) { c in
                            Button { model.dial(c) } label: {
                                HStack {
                                    Text(c.name)
                                    Spacer()
                                    if model.beacons.contains(where: { $0.pairedDevice == c.deviceId }) {
                                        Label("Nearby", systemImage: "dot.radiowaves.left.and.right").labelStyle(.iconOnly)
                                    }
                                }
                            }
                        }
                    }
                }

                if !model.received.isEmpty {
                    Section("Received") {
                        ForEach(model.received, id: \.self) { url in
                            ShareLink(item: url) { Label(url.lastPathComponent, systemImage: "doc") }
                        }
                    }
                }

                Section("Log") {
                    ForEach(Array(model.log.suffix(30).enumerated()), id: \.offset) { _, line in
                        Text(line).font(.caption.monospaced())
                    }
                }
            }
            .navigationTitle("CrownLink")
            .fileImporter(isPresented: $picking, allowedContentTypes: [.item]) { result in
                if case let .success(url) = result { model.send(url) }
            }
            .task { model.startScanning() }
        }
    }
}
