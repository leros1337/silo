import Foundation

/// Built-in table of well-known SSH host key fingerprints, used to put a name
/// on the host of an SSH login request (PROTOCOL.md §7).
///
/// Sources (official vendor documentation, fetched 2026-12-04):
/// - GitHub:    https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/githubs-ssh-key-fingerprints
/// - GitLab:    https://docs.gitlab.com/user/gitlab_com/  (section "SSH host keys fingerprints")
/// - Bitbucket: https://support.atlassian.com/bitbucket-cloud/docs/configure-ssh-and-two-step-verification/
///
/// GitHub's retired DSA key is intentionally omitted. Update when a vendor rotates keys.
public enum KnownHosts {
    public static let fingerprints: [String: String] = [
        // github.com
        "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU": "github.com", // Ed25519
        "SHA256:p2QAMXNIC1TJYWeIOttrVc98/R1BUFWu3/LiyKgUfQM": "github.com", // ECDSA
        "SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s": "github.com", // RSA
        // gitlab.com
        "SHA256:HbW3g8zUjNSksFbqTiUWPWg2Bq1x8xdGUrliXFzSnUw": "gitlab.com", // ECDSA
        "SHA256:eUXGGm1YGsMAS7vkcx6JOJdOGHPem5gQp4taiCfCLB8": "gitlab.com", // Ed25519
        "SHA256:ROQFvPThGrW4RuWLoL9tq9I9zJ42fK4XywyRtbOz/EQ": "gitlab.com", // RSA
        // bitbucket.org
        "SHA256:FC73VB6C4OQLSCrjEayhMp9UMxS97caD/Yyi2bhW/J0": "bitbucket.org", // ECDSA
        "SHA256:ybgmFkzwOSotHTHLJgHO0QN8L0xErw6vd0VhFA9m3SM": "bitbucket.org", // Ed25519
        "SHA256:46OSHA1Rmj8E8ERTC6xkNcmGOw9oFxYr0WF6zWW8l1E": "bitbucket.org", // RSA
    ]

    public static func name(forFingerprint fingerprint: String) -> String? { fingerprints[fingerprint] }

    public static func name(forHostKeyBlob blob: Data) -> String? {
        name(forFingerprint: SSHFingerprint.sha256(blob))
    }
}
