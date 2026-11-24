package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"golang.org/x/term"

	"github.com/xity4uu-a11y/vault-zero/internal/audit"
	"github.com/xity4uu-a11y/vault-zero/internal/crypto"
	"github.com/xity4uu-a11y/vault-zero/internal/plugins"
	"github.com/xity4uu-a11y/vault-zero/internal/runner"
	"github.com/xity4uu-a11y/vault-zero/internal/server"
	"github.com/xity4uu-a11y/vault-zero/internal/vault"
)

var (
	Version   = "1.0.0"
	Commit    = "local"
	BuildDate = "2026-01-01"
)

func main() {
	os.Exit(runCLI(os.Args[1:]))
}

func runCLI(args []string) int {
	if len(args) == 0 {
		printRootUsage(os.Stdout)
		return 0
	}

	cmd := args[0]
	rest := args[1:]

	switch cmd {
	case "-h", "--help", "help":
		printRootUsage(os.Stdout)
		return 0
	case "-v", "--version", "version":
		fmt.Printf("vault-zero v%s (commit=%s, built=%s, crypto=argon2id+aes-256-gcm)\n", Version, Commit, BuildDate)
		return 0
	case "init":
		return cmdInit(rest)
	case "set":
		return cmdSet(rest)
	case "get":
		return cmdGet(rest)
	case "delete", "rm":
		return cmdDelete(rest)
	case "list", "ls":
		return cmdList(rest)
	case "run":
		return cmdRun(rest)
	case "gen", "generate":
		return cmdGen(rest)
	case "import-env":
		return cmdImportEnv(rest)
	case "export-template":
		return cmdExportTemplate(rest)
	case "rotate-master":
		return cmdRotateMaster(rest)
	case "audit":
		return cmdAudit(rest)
	case "serve":
		return cmdServe(rest)
	case "validate-plugins":
		return cmdValidatePlugins(rest)
	default:
		fmt.Fprintf(os.Stderr, "vault-zero: unknown command %q\nRun 'vault-zero --help' for usage.\n", cmd)
		return 2
	}
}

func printRootUsage(w io.Writer) {
	fmt.Fprintln(w, `vault-zero — Zero-Knowledge Developer Secret Manager (Argon2id + AES-256-GCM)

Usage:
  vault-zero <command> [flags]

Commands:
  init              Initialize a new encrypted .vz vault file
  set               Create or update a secret in an environment (with version history)
  get               Retrieve a secret value from an environment
  delete            Remove a secret from an environment
  list              List secrets in an environment (masked by default)
  run               Decrypt secrets in RAM and inject into a subprocess (zero disk .env)
  gen               Generate a rejection-sampled CSPRNG secret or passphrase
  import-env        Import keys from a legacy .env file into an encrypted environment
  export-template   Generate a key-only .env.example skeleton (never exports values)
  rotate-master     Re-encrypt the vault with a new master passphrase and fresh salt
  audit             Run local entropy, cross-env reuse, and 90-day rotation audit
  serve             Start the loopback-only JSON daemon for the desktop UI
  validate-plugins  Validate community CLI plugin manifests in plugins/
  version           Print version and cryptographic specification

Passphrase resolution order:
  1. VAULT_ZERO_PASSPHRASE environment variable
  2. --passphrase-stdin flag
  3. Interactive hidden terminal prompt`)
}

// resolveDefaultVaultPath checks .vault-zero.json if present, falling back to project.vz.
func resolveDefaultVaultPath() string {
	if raw, err := os.ReadFile(".vault-zero.json"); err == nil {
		var cfg struct {
			VaultFile string `json:"vault_file"`
		}
		if json.Unmarshal(raw, &cfg) == nil && strings.TrimSpace(cfg.VaultFile) != "" {
			return strings.TrimSpace(cfg.VaultFile)
		}
	}
	return "project.vz"
}

// reorderFlags moves --flag / --flag value arguments ahead of positional arguments
// (stopping before "--") so users can place flags in any natural order.
func reorderFlags(args []string, boolFlags map[string]bool) []string {
	var flagsPart, posPart, tailPart []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			tailPart = args[i:]
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flagsPart = append(flagsPart, a)
			if strings.Contains(a, "=") {
				continue
			}
			name := strings.TrimLeft(a, "-")
			if !boolFlags[name] && i+1 < len(args) && args[i+1] != "--" {
				i++
				flagsPart = append(flagsPart, args[i])
			}
			continue
		}
		posPart = append(posPart, a)
	}
	out := make([]string, 0, len(args))
	out = append(out, flagsPart...)
	out = append(out, posPart...)
	out = append(out, tailPart...)
	return out
}

func readPassphrase(prompt string, fromStdin bool, envVar string) ([]byte, error) {
	if envVar != "" {
		if v := os.Getenv(envVar); v != "" {
			return []byte(v), nil
		}
	}
	if fromStdin {
		reader := bufio.NewReader(os.Stdin)
		line, err := reader.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("read passphrase from stdin: %w", err)
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			return nil, crypto.ErrEmptyPassphrase
		}
		return []byte(line), nil
	}

	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return nil, errors.New("passphrase required: set VAULT_ZERO_PASSPHRASE, pass --passphrase-stdin, or run in an interactive terminal")
	}

	fmt.Fprint(os.Stderr, prompt)
	pw, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return nil, fmt.Errorf("read password: %w", err)
	}
	if len(pw) == 0 {
		return nil, crypto.ErrEmptyPassphrase
	}
	return pw, nil
}

func cmdInit(args []string) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	vaultPath := fs.String("vault", resolveDefaultVaultPath(), "Path to encrypted .vz vault file")
	name := fs.String("name", "", "Logical vault name")
	passStdin := fs.Bool("passphrase-stdin", false, "Read master passphrase from stdin")

	if err := fs.Parse(reorderFlags(args, map[string]bool{"passphrase-stdin": true})); err != nil {
		return 2
	}

	pass, err := readPassphrase("Create master passphrase: ", *passStdin, "VAULT_ZERO_PASSPHRASE")
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	defer crypto.ZeroBytes(pass)

	v, err := vault.Init(*vaultPath, *name, pass, crypto.DefaultKDFParams())
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	fmt.Printf("Initialized encrypted vault %s (name=%s, envs=%s, kdf=argon2id, cipher=aes-256-gcm)\n",
		v.Path, v.Payload.VaultName, strings.Join(v.Payload.Environments, ","))
	return 0
}

func cmdSet(args []string) int {
	fs := flag.NewFlagSet("set", flag.ContinueOnError)
	vaultPath := fs.String("vault", resolveDefaultVaultPath(), "Path to .vz vault file")
	env := fs.String("env", "dev", "Target environment (dev, staging, prod, or custom)")
	note := fs.String("note", "", "Optional secret description or rotation note")
	tagsRaw := fs.String("tags", "", "Comma-separated tags")
	passStdin := fs.Bool("passphrase-stdin", false, "Read master passphrase from stdin")

	if err := fs.Parse(reorderFlags(args, map[string]bool{"passphrase-stdin": true})); err != nil {
		return 2
	}
	pos := fs.Args()
	if len(pos) < 1 || len(pos) > 2 {
		fmt.Fprintln(os.Stderr, "usage: vault-zero set KEY [VALUE] [--env dev] [--note \"...\"] [--tags a,b] [--vault project.vz]")
		return 2
	}

	key := pos[0]
	var value string
	if len(pos) == 2 {
		value = pos[1]
	} else {
		valBytes, err := readPassphrase(fmt.Sprintf("Enter secret value for %s/%s: ", *env, key), false, "")
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		value = string(valBytes)
		crypto.ZeroBytes(valBytes)
	}

	pass, err := readPassphrase("Master passphrase: ", *passStdin, "VAULT_ZERO_PASSPHRASE")
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	defer crypto.ZeroBytes(pass)

	v, err := vault.Load(*vaultPath, pass)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	var tags []string
	if strings.TrimSpace(*tagsRaw) != "" {
		tags = strings.Split(*tagsRaw, ",")
	}
	entry, err := v.Set(*env, key, value, *note, tags)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if err := v.Save(pass); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	fmt.Printf("Stored %s/%s (v%d, rotated=%s)\n", entry.Env, entry.Key, entry.Version, entry.RotatedAt.Format(time.RFC3339))
	return 0
}

func cmdGet(args []string) int {
	fs := flag.NewFlagSet("get", flag.ContinueOnError)
	vaultPath := fs.String("vault", resolveDefaultVaultPath(), "Path to .vz vault file")
	env := fs.String("env", "dev", "Environment name")
	raw := fs.Bool("raw", false, "Print raw secret value only without metadata")
	passStdin := fs.Bool("passphrase-stdin", false, "Read master passphrase from stdin")

	if err := fs.Parse(reorderFlags(args, map[string]bool{"raw": true, "passphrase-stdin": true})); err != nil {
		return 2
	}
	pos := fs.Args()
	if len(pos) != 1 {
		fmt.Fprintln(os.Stderr, "usage: vault-zero get KEY [--env dev] [--raw] [--vault project.vz]")
		return 2
	}

	pass, err := readPassphrase("Master passphrase: ", *passStdin, "VAULT_ZERO_PASSPHRASE")
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	defer crypto.ZeroBytes(pass)

	v, err := vault.Load(*vaultPath, pass)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	entry, err := v.Get(*env, pos[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	if *raw {
		fmt.Print(entry.Value)
		return 0
	}
	fmt.Printf("%s=%s\n", entry.Key, entry.Value)
	return 0
}

func cmdDelete(args []string) int {
	fs := flag.NewFlagSet("delete", flag.ContinueOnError)
	vaultPath := fs.String("vault", resolveDefaultVaultPath(), "Path to .vz vault file")
	env := fs.String("env", "dev", "Environment name")
	passStdin := fs.Bool("passphrase-stdin", false, "Read master passphrase from stdin")

	if err := fs.Parse(reorderFlags(args, map[string]bool{"passphrase-stdin": true})); err != nil {
		return 2
	}
	pos := fs.Args()
	if len(pos) != 1 {
		fmt.Fprintln(os.Stderr, "usage: vault-zero delete KEY [--env dev] [--vault project.vz]")
		return 2
	}

	pass, err := readPassphrase("Master passphrase: ", *passStdin, "VAULT_ZERO_PASSPHRASE")
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	defer crypto.ZeroBytes(pass)

	v, err := vault.Load(*vaultPath, pass)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if err := v.Delete(*env, pos[0]); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if err := v.Save(pass); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	fmt.Printf("Deleted %s/%s\n", *env, pos[0])
	return 0
}

func cmdList(args []string) int {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	vaultPath := fs.String("vault", resolveDefaultVaultPath(), "Path to .vz vault file")
	env := fs.String("env", "", "Filter by environment (omit for all)")
	reveal := fs.Bool("reveal", false, "Show plaintext secret values")
	asJSON := fs.Bool("json", false, "Output JSON")
	passStdin := fs.Bool("passphrase-stdin", false, "Read master passphrase from stdin")

	if err := fs.Parse(reorderFlags(args, map[string]bool{"reveal": true, "json": true, "passphrase-stdin": true})); err != nil {
		return 2
	}

	pass, err := readPassphrase("Master passphrase: ", *passStdin, "VAULT_ZERO_PASSPHRASE")
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	defer crypto.ZeroBytes(pass)

	v, err := vault.Load(*vaultPath, pass)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	entries := v.List(*env)
	if !*reveal {
		for _, e := range entries {
			e.Value = "********"
			e.History = nil
		}
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(entries)
		return 0
	}

	if len(entries) == 0 {
		fmt.Println("No secrets stored.")
		return 0
	}

	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ENV\tKEY\tVALUE\tVERSION\tROTATED\tTAGS")
	for _, e := range entries {
		fmt.Fprintf(tw, "%s\t%s\t%s\tv%d\t%s\t%s\n",
			e.Env, e.Key, e.Value, e.Version, e.RotatedAt.Format("2006-01-02"), strings.Join(e.Tags, ","))
	}
	_ = tw.Flush()
	return 0
}

func cmdRun(args []string) int {
	// Split arguments at "--" so child command flags are untouched.
	var flagArgs, childCmd []string
	sepIdx := -1
	for i, a := range args {
		if a == "--" {
			sepIdx = i
			break
		}
	}
	if sepIdx >= 0 {
		flagArgs = args[:sepIdx]
		childCmd = args[sepIdx+1:]
	} else {
		flagArgs = args
	}

	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	vaultPath := fs.String("vault", resolveDefaultVaultPath(), "Path to .vz vault file")
	env := fs.String("env", "dev", "Environment to inject into child process")
	redact := fs.Bool("redact-output", false, "Scrub accidental secret leaks from child stdout/stderr")
	passStdin := fs.Bool("passphrase-stdin", false, "Read master passphrase from stdin")

	if err := fs.Parse(flagArgs); err != nil {
		return 2
	}
	if len(childCmd) == 0 {
		childCmd = fs.Args()
	}
	if len(childCmd) == 0 {
		fmt.Fprintln(os.Stderr, "usage: vault-zero run [--env dev] [--redact-output] [--vault project.vz] -- <command> [args...]")
		return 2
	}

	pass, err := readPassphrase("Master passphrase: ", *passStdin, "VAULT_ZERO_PASSPHRASE")
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	v, err := vault.Load(*vaultPath, pass)
	crypto.ZeroBytes(pass)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	secrets := v.EnvMap(*env)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	res, err := runner.Execute(ctx, runner.RunOptions{
		Command:      childCmd,
		Secrets:      secrets,
		RedactOutput: *redact,
		Stdin:        os.Stdin,
		Stdout:       os.Stdout,
		Stderr:       os.Stderr,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	return res.ExitCode
}

func cmdGen(args []string) int {
	fs := flag.NewFlagSet("gen", flag.ContinueOnError)
	mode := fs.String("mode", "random", "Generation mode: random, hex, base64url, passphrase, custom")
	length := fs.Int("length", 32, "Character length (or byte length for hex/base64url)")
	words := fs.Int("words", 6, "Word count for passphrase mode")
	separator := fs.String("separator", "-", "Word separator for passphrase mode")
	charset := fs.String("charset", "", "Custom alphabet for custom mode")
	noUpper := fs.Bool("no-upper", false, "Exclude uppercase letters in random mode")
	noLower := fs.Bool("no-lower", false, "Exclude lowercase letters in random mode")
	noDigits := fs.Bool("no-digits", false, "Exclude digits in random mode")
	noSymbols := fs.Bool("no-symbols", false, "Exclude symbols in random mode")
	asJSON := fs.Bool("json", false, "Output JSON with entropy metadata")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	res, err := crypto.GenerateSecret(crypto.GenerateOptions{
		Mode:           crypto.GenerateMode(*mode),
		Length:         *length,
		Words:          *words,
		Separator:      *separator,
		Charset:        *charset,
		IncludeUpper:   !*noUpper,
		IncludeLower:   !*noLower,
		IncludeDigits:  !*noDigits,
		IncludeSymbols: !*noSymbols,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
		return 0
	}
	fmt.Println(res.Value)
	return 0
}

func cmdImportEnv(args []string) int {
	fs := flag.NewFlagSet("import-env", flag.ContinueOnError)
	vaultPath := fs.String("vault", resolveDefaultVaultPath(), "Path to .vz vault file")
	env := fs.String("env", "dev", "Target environment")
	overwrite := fs.Bool("overwrite", false, "Overwrite existing keys")
	passStdin := fs.Bool("passphrase-stdin", false, "Read master passphrase from stdin")

	if err := fs.Parse(reorderFlags(args, map[string]bool{"overwrite": true, "passphrase-stdin": true})); err != nil {
		return 2
	}
	pos := fs.Args()
	if len(pos) != 1 {
		fmt.Fprintln(os.Stderr, "usage: vault-zero import-env <file.env> [--env dev] [--overwrite] [--vault project.vz]")
		return 2
	}

	pass, err := readPassphrase("Master passphrase: ", *passStdin, "VAULT_ZERO_PASSPHRASE")
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	defer crypto.ZeroBytes(pass)

	v, err := vault.Load(*vaultPath, pass)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	report, err := v.ImportEnvFile(*env, pos[0], *overwrite)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if err := v.Save(pass); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	fmt.Printf("Imported dotenv into env=%s: imported=%d updated=%d skipped=%d\n",
		report.Env, report.Imported, report.Updated, report.Skipped)
	return 0
}

func cmdExportTemplate(args []string) int {
	fs := flag.NewFlagSet("export-template", flag.ContinueOnError)
	vaultPath := fs.String("vault", resolveDefaultVaultPath(), "Path to .vz vault file")
	env := fs.String("env", "dev", "Environment to export key skeleton from")
	outPath := fs.String("out", "", "Write template to file instead of stdout")
	passStdin := fs.Bool("passphrase-stdin", false, "Read master passphrase from stdin")

	if err := fs.Parse(reorderFlags(args, map[string]bool{"passphrase-stdin": true})); err != nil {
		return 2
	}

	pass, err := readPassphrase("Master passphrase: ", *passStdin, "VAULT_ZERO_PASSPHRASE")
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	defer crypto.ZeroBytes(pass)

	v, err := vault.Load(*vaultPath, pass)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	tmpl := v.ExportTemplate(*env)
	if *outPath != "" {
		if err := os.WriteFile(*outPath, []byte(tmpl), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "error: write %s: %v\n", *outPath, err)
			return 1
		}
		fmt.Printf("Wrote key-only skeleton to %s (0 secret values exported)\n", *outPath)
		return 0
	}
	fmt.Print(tmpl)
	return 0
}

func cmdRotateMaster(args []string) int {
	fs := flag.NewFlagSet("rotate-master", flag.ContinueOnError)
	vaultPath := fs.String("vault", resolveDefaultVaultPath(), "Path to .vz vault file")
	passStdin := fs.Bool("passphrase-stdin", false, "Read current passphrase from stdin")

	if err := fs.Parse(reorderFlags(args, map[string]bool{"passphrase-stdin": true})); err != nil {
		return 2
	}

	oldPass, err := readPassphrase("Current master passphrase: ", *passStdin, "VAULT_ZERO_PASSPHRASE")
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	defer crypto.ZeroBytes(oldPass)

	v, err := vault.Load(*vaultPath, oldPass)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	newPass, err := readPassphrase("New master passphrase: ", false, "VAULT_ZERO_NEW_PASSPHRASE")
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	defer crypto.ZeroBytes(newPass)

	if err := v.RotateMaster(newPass, crypto.DefaultKDFParams()); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	fmt.Printf("Rotated master passphrase for %s with fresh Argon2id salt and AES-256-GCM nonce\n", v.Path)
	return 0
}

func cmdAudit(args []string) int {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	vaultPath := fs.String("vault", resolveDefaultVaultPath(), "Path to .vz vault file")
	asJSON := fs.Bool("json", false, "Output structured JSON report")
	passStdin := fs.Bool("passphrase-stdin", false, "Read master passphrase from stdin")

	if err := fs.Parse(reorderFlags(args, map[string]bool{"json": true, "passphrase-stdin": true})); err != nil {
		return 2
	}

	pass, err := readPassphrase("Master passphrase: ", *passStdin, "VAULT_ZERO_PASSPHRASE")
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	defer crypto.ZeroBytes(pass)

	v, err := vault.Load(*vaultPath, pass)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	report := audit.Scan(v, time.Now().UTC())
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
		return 0
	}

	fmt.Printf("Vault Security Audit: %s\n", report.VaultName)
	fmt.Printf("Score: %d/100 (Grade %s) | Secrets: %d | Healthy: %d | Avg Entropy: %.1f bits\n",
		report.Score, report.Grade, report.TotalSecrets, report.Metrics.HealthySecrets, report.Metrics.AverageEntropyBits)
	if len(report.Findings) == 0 {
		fmt.Println("No hygiene issues detected.")
		return 0
	}

	fmt.Println()
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tSEVERITY\tRULE\tTARGET\tMESSAGE")
	for _, f := range report.Findings {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s/%s\t%s\n",
			f.ID, strings.ToUpper(string(f.Severity)), f.Rule, f.Env, f.Key, f.Message)
	}
	_ = tw.Flush()
	return 0
}

func cmdServe(args []string) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	addr := fs.String("addr", "127.0.0.1:41900", "Loopback bind address")
	vaultPath := fs.String("vault", resolveDefaultVaultPath(), "Default .vz vault file path")
	pluginsDir := fs.String("plugins", "plugins", "Directory containing plugin JSON manifests")
	autoLockSec := fs.Int("auto-lock", 300, "Inactivity auto-lock duration in seconds")
	token := fs.String("token", os.Getenv("VAULT_ZERO_DAEMON_TOKEN"), "Explicit session token (generated automatically if empty)")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	d, err := server.NewDaemon(server.Config{
		Addr:             *addr,
		VaultPath:        *vaultPath,
		PluginsDir:       *pluginsDir,
		Version:          Version,
		Token:            *token,
		AutoLockDuration: time.Duration(*autoLockSec) * time.Second,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	d.StartAutoLockLoop(ctx)

	srv := &http.Server{
		Addr:              *addr,
		Handler:           d.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	// Emit machine-readable startup header for desktop bridge discovery.
	startup, _ := json.Marshal(map[string]any{
		"status":     "listening",
		"addr":       *addr,
		"vault_path": *vaultPath,
		"token":      d.Token(),
		"auto_lock":  *autoLockSec,
	})
	fmt.Println(string(startup))

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		d.Lock()
		_ = srv.Shutdown(shutdownCtx)
	}()

	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

func cmdValidatePlugins(args []string) int {
	fs := flag.NewFlagSet("validate-plugins", flag.ContinueOnError)
	dir := fs.String("dir", "plugins", "Path to plugins manifest directory")
	asJSON := fs.Bool("json", false, "Output JSON")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	_, results, err := plugins.LoadDir(*dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	passed := 0
	for _, r := range results {
		if r.Valid {
			passed++
		}
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
			"total":   len(results),
			"passed":  passed,
			"results": results,
		})
		if passed != len(results) {
			return 1
		}
		return 0
	}

	for _, r := range results {
		if r.Valid {
			fmt.Printf("PASS  %s  (%s)\n", r.File, r.ID)
		} else {
			fmt.Printf("FAIL  %s  (%s)\n", r.File, strings.Join(r.Errors, "; "))
		}
	}
	fmt.Printf("Validated %d/%d plugin manifests.\n", passed, len(results))
	if passed != len(results) {
		return 1
	}
	return 0
}
