package actions

// SSHPipeCommand is the hidden silo-agent subcommand that git runs as its ssh
// on Windows: silo-agent ssh-pipe <ssh> <args...> (see SSHPipe).
const SSHPipeCommand = "ssh-pipe"

// sshPipeExit is ssh's own exit status for a failure before any connection.
const sshPipeExit = 255
