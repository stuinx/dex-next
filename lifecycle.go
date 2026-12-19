package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"unicode"
)

const deleteWireGuard = `if [ "$wg_exists" = 1 ]; then ip link del dev dexwg0; fi
`

const listNFT = `tables=$(nft list tables ip)
`

const deleteNFT = listNFT + `if printf '%s\n' "$tables" | grep -Fxq 'table ip dex_next'; then
  nft delete table ip dex_next
fi
`

func gatewayRuleCheck(g *Gateway) string {
	source := strings.TrimSuffix(g.Source, "/32")
	if source == "0.0.0.0/0" {
		source = "all"
	}
	return fmt.Sprintf(`managed_rule=$(ip -4 rule show priority %[1]d from %[2]s table %[3]d)
priority_rules=$(ip -4 rule show priority %[1]d)
table_rules=$(ip -4 rule show table %[3]d)
case "$managed_rule" in *'
'*) echo 'duplicate gateway policy rules' >&2; exit 1;; esac
if [ "$priority_rules" != "$managed_rule" ] || [ "$table_rules" != "$managed_rule" ]; then
  echo 'gateway policy priority or table is in use' >&2
  exit 1
fi
if [ -n "$managed_rule" ]; then
  read -r priority from source lookup table rest <<RULE
$managed_rule
RULE
  if [ "$from" != from ] || [ "$source" != %[4]s ] || [ "$lookup" != lookup ] || [ -n "$rest" ]; then
    echo 'gateway policy rule is not managed by dex-next' >&2
    exit 1
  fi
fi
`, g.Priority, g.Source, g.Table, source)
}

func renderDown(c Config) (string, error) {
	if _, err := plan(c); err != nil {
		return "", err
	}
	var pre, steps strings.Builder
	pre.WriteString("set -eu\ncommand -v ip >/dev/null\n")
	if g := c.Gateway; g != nil {
		pre.WriteString(gatewayRuleCheck(g))
		fmt.Fprintf(&pre, `if ! routes=$(LC_ALL=C ip -4 route show table %d 2>&1); then
  case "$routes" in
    *'FIB table does not exist'*) routes=;;
    *) printf '%%s\n' "$routes" >&2; exit 1;;
  esac
fi
`, g.Table)
		fmt.Fprintf(&steps, `if [ -n "$managed_rule" ]; then ip -4 rule del priority %d from %s lookup %d; fi
if [ -n "$routes" ]; then ip -4 route flush table %d; fi
`, g.Priority, g.Source, g.Table, g.Table)
	}
	if c.Tunnel != nil || len(c.Forwards) != 0 {
		pre.WriteString("command -v nft >/dev/null\n")
		steps.WriteString(deleteNFT)
	}
	if c.Tunnel != nil {
		pre.WriteString(wireGuardLink)
		steps.WriteString(deleteWireGuard)
	}
	return pre.String() + steps.String(), nil
}

func renderService(config string) (string, error) {
	absolute, err := filepath.Abs(config)
	if err != nil {
		return "", err
	}
	if strings.ContainsFunc(absolute, unicode.IsControl) {
		return "", fmt.Errorf("invalid control character in service config path")
	}
	configArg := `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "%", "%%", "$", "$$").Replace(absolute) + `"`
	return fmt.Sprintf(`[Unit]
Description=dex-next network configuration
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/bin/dex-next reconcile %[1]s
ExecReload=/usr/local/bin/dex-next reconcile %[1]s
ExecStop=/usr/local/bin/dex-next down %[1]s

[Install]
WantedBy=multi-user.target
`, configArg), nil
}

func status() error {
	script := "set -eu\n" + wireGuardLink + `if [ "$wg_exists" = 1 ]; then
  WG_HIDE_KEYS=always wg show dexwg0
else
  echo 'WireGuard dexwg0: absent'
fi
if command -v nft >/dev/null; then
` + listNFT + `  if printf '%s\n' "$tables" | grep -Fxq 'table ip dex_next'; then
    nft list table ip dex_next
  else
    echo 'nftables ip dex_next: absent'
  fi
else
  echo 'nftables: nft is unavailable'
fi
`
	cmd := exec.Command("/bin/sh", "-s")
	cmd.Stdin = strings.NewReader(script)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}
