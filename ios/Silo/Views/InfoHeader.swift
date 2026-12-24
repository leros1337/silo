import SwiftUI

/// A section header whose explanation is behind an info button.
struct InfoHeader: View {
    let title: LocalizedStringKey
    let info: Text
    @State private var shown = false

    init(_ title: LocalizedStringKey, info: Text) {
        self.title = title
        self.info = info
    }

    var body: some View {
        HStack(spacing: 6) {
            Text(title)
            Button { shown = true } label: {
                Image(systemName: "info.circle")
                    .font(.body)
                    .padding(8) // a larger area to tap
                    .contentShape(.rect)
            }
            .padding(-8)
            .buttonStyle(.borderless)
            .accessibilityLabel(Text("About \(Text(title))"))
            .popover(isPresented: $shown) {
                ScrollView {
                    info.font(.callout)
                        .foregroundStyle(Color.primary) // not the header's grey
                        .textCase(nil)
                        .multilineTextAlignment(.leading)
                        .fixedSize(horizontal: false, vertical: true)
                        .padding()
                }
                .scrollBounceBehavior(.basedOnSize)
                .frame(idealWidth: 320, maxWidth: 340)
                .presentationCompactAdaptation(.popover)
            }
        }
    }
}
