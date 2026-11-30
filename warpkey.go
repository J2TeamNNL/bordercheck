package main

import (
	"context"
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/ptrinh/bordercheck/internal/checks"
)

//go:embed warpkey.js
var warpKeyJS string

// warpKeyAppleScript asks for an administrator's name and password with the
// system's own dialog, then runs the script given as its argument as root
// inside this person's login session (launchctl asuser): root to write the
// System keychain, the session because the keychain refuses to change an
// item's access without one. The script travels as an argument, never as a
// file another process could swap.
const warpKeyAppleScript = `on run argv
do shell script "/bin/launchctl asuser " & (item 1 of argv) & " /usr/bin/osascript -l JavaScript -e " & quoted form of (item 2 of argv) & " 2>&1" with prompt "BorderCheck: let browsers use this computer's Cloudflare certificate without asking for a password each time." with administrator privileges
end run`

// runWarpKey is "bordercheck warp-key": the one command that changes
// something outside BorderCheck's own files. macOS, Cloudflare One client in
// Posture only mode: the client keeps the device certificate's private key in
// the System keychain open to itself only, so a browser asks for an
// administrator's name and password every time it presents the certificate.
// This opens the key to all applications, once, the same change as Keychain
// Access > Access Control > "Allow all applications to access this item".
func runWarpKey(args []string) int {
	fs := flag.NewFlagSet("bordercheck warp-key", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		return fail(fmt.Errorf("warp-key: unexpected argument %q", fs.Arg(0)))
	}
	if runtime.GOOS != "darwin" {
		return fail(errors.New("warp-key is for macOS: only there do browsers ask for a password to use the Cloudflare certificate"))
	}
	ctx := context.Background()
	if !checks.WarpKeyAsks(ctx) {
		fmt.Println("Nothing to do: no Cloudflare certificate key in the System keychain is closed to browsers.")
		return 0
	}
	fmt.Println("macOS will ask for an administrator's name and password, once.")
	c, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(c, "/usr/bin/osascript", "-e", warpKeyAppleScript, "--", strconv.Itoa(os.Getuid()), warpKeyJS).CombinedOutput()
	res := strings.TrimSpace(string(out))
	if err != nil {
		if strings.Contains(res, "-128") { // the person pressed Cancel
			return fail(errors.New("warp-key: cancelled, nothing changed"))
		}
		return fail(fmt.Errorf("warp-key: %s", res))
	}
	if checks.WarpKeyAsks(ctx) {
		return fail(fmt.Errorf("warp-key: the key is still closed to browsers (%s); do it by hand in Keychain Access: System > Certificates > the certificate named with a device ID > Imported Private Key > Access Control > Allow all applications to access this item", res))
	}
	fmt.Println("Done: browsers can now use this computer's Cloudflare certificate without a password.")
	fmt.Println("Quit your browser completely (Cmd+Q) and open it again; it will only ask you to choose the certificate.")
	return 0
}
