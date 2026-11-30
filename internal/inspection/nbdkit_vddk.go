package inspection

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/kubev2v/vm-migration-detective/internal/cmdbuilder"
	"github.com/kubev2v/vm-migration-detective/internal/tlsconfig"
	"github.com/kubev2v/vm-migration-detective/internal/vddk"
	"github.com/kubev2v/vm-migration-detective/internal/vsphere"
	"github.com/sirupsen/logrus"
)

// NBDKitSession represents an NBD server session created by nbdkit.
type NBDKitSession struct {
	NBDURL       string // Unix socket path or NBD URL
	socketPath   string // Unix socket path (if using Unix socket)
	passwordFile string // Temporary password file path
	cmd          *exec.Cmd
	logger       *logrus.Logger
}

// OpenWithNBDKitVDDK opens a VMware snapshot using nbdkit with the available transport.
// VDDK is preferred when installed; NFC is used when VDDK is unavailable.
// Parameters:
//   - vmMoref: VM managed object reference (e.g., "vm-123")
//   - snapshotMoref: Snapshot managed object reference (e.g., "snapshot-456")
//   - baseDiskPath: Base VMDK disk path (e.g., "[datastore] vm/vm.vmdk")
//   - vcenterURL: vCenter URL (e.g., "https://vcenter.example.com")
//   - username: vCenter username
//   - password: vCenter password
//   - logger: Logger instance
func OpenWithNBDKitVDDK(
	ctx context.Context,
	vmMoref string,
	snapshotMoref string,
	baseDiskPath string,
	vcenterURL string,
	username string,
	password string,
	tlsConfig *tlsconfig.Config,
	logger *logrus.Logger,
) (*NBDKitSession, error) {
	return openWithNBDKit(ctx, vmMoref, snapshotMoref, baseDiskPath, vcenterURL, username, password, tlsConfig, nil, logger)
}

type snapshotDiskPathResolver interface {
	GetSnapshotDiskFilePath(ctx context.Context, snapshotMoref, baseDiskPath string) (string, error)
}

// resolveNBDKitThumbprint returns the thumbprint nbdkit's VDDK plugin should
// use. A configured thumbprint is returned as-is. Otherwise computeFn is
// called to retrieve one from the vCenter certificate - VDDK needs a
// thumbprint to connect even when tlsConfig.Insecure is true, so this is
// attempted regardless of that flag. Computation failure is fatal when not
// in insecure mode (the caller asked for verified TLS and couldn't get it);
// in insecure mode it is not, since the caller has already opted out of
// certificate verification and nbdkit will simply skip TLS verification too.
func resolveNBDKitThumbprint(
	tlsConfig *tlsconfig.Config,
	vcenterHost string,
	logger *logrus.Logger,
	computeFn func(string, *tlsconfig.Config) (string, error),
) (string, error) {
	if thumbprint := tlsConfig.ForNBDKit(); thumbprint != "" {
		return thumbprint, nil
	}

	computed, err := computeFn(vcenterHost, tlsConfig)
	if err != nil {
		if !tlsConfig.Insecure {
			return "", fmt.Errorf("failed to get vCenter thumbprint: %w", err)
		}
		if logger != nil {
			logger.WithError(err).Warn("Failed to compute vCenter thumbprint in insecure mode, proceeding without it")
		}
		return "", nil
	}
	return computed, nil
}

func openWithNBDKit(
	ctx context.Context,
	vmMoref string,
	snapshotMoref string,
	baseDiskPath string,
	vcenterURL string,
	username string,
	password string,
	tlsConfig *tlsconfig.Config,
	pathResolver snapshotDiskPathResolver,
	logger *logrus.Logger,
) (*NBDKitSession, error) {
	// Parse vCenter URL to extract hostname
	parsedURL, err := url.Parse(vcenterURL)
	if err != nil {
		return nil, fmt.Errorf("failed to parse vCenter URL: %w", err)
	}
	vcenterHost := parsedURL.Hostname()

	// Validate TLS config
	if tlsConfig == nil {
		return nil, fmt.Errorf("TLS configuration is required")
	}

	// Get thumbprint from TLS config or compute it. nbdkit's VDDK plugin needs
	// a thumbprint to connect even in insecure mode, so this is attempted
	// regardless of tlsConfig.Insecure; only the failure handling differs.
	thumbprint, err := resolveNBDKitThumbprint(tlsConfig, vcenterHost, logger, tlsconfig.GetVCenterThumbprint)
	if err != nil {
		return nil, err
	}

	if logger != nil && thumbprint != "" {
		logger.WithField("thumbprint", thumbprint).Debug("Using vCenter thumbprint")
	} else if logger != nil {
		logger.Warn("No thumbprint available - nbdkit will not verify TLS certificate")
	}
	// Create temporary Unix socket for nbdkit (more reliable than TCP port)
	socketPath := filepath.Join("/tmp", fmt.Sprintf("nbdkit-%s.sock", uuid.New().String()))

	vddkLibDir := vddk.GetLibDir()
	nbdkitPlugin := "vddk"
	if info, err := os.Stat(vddkLibDir); err != nil || !info.IsDir() {
		nbdkitPlugin = "/usr/lib64/nbdkit/plugins/nbdkit-nfc-plugin.so"
		if _, err := os.Stat("/opt/nbdkit-nfc-plugin.so"); err == nil {
			nbdkitPlugin = "/opt/nbdkit-nfc-plugin.so"
		} else if _, err := os.Stat(nbdkitPlugin); err != nil {
			return nil, fmt.Errorf("VDDK library directory or nbdkit-nfc plugin not found")
		}
	}

	diskFile := baseDiskPath
	if nbdkitPlugin != "vddk" {
		if pathResolver == nil {
			vsphereClient, err := vsphere.NewClient(ctx, vcenterURL, username, password, tlsConfig, logger)
			if err != nil {
				return nil, fmt.Errorf("failed to connect to vSphere to resolve snapshot disk path: %w", err)
			}
			defer vsphereClient.Close()
			pathResolver = vsphereClient
		}
		diskFile, err = pathResolver.GetSnapshotDiskFilePath(ctx, snapshotMoref, baseDiskPath)
		if err != nil {
			return nil, fmt.Errorf("failed to resolve NFC snapshot disk path: %w", err)
		}
	}

	// Create temporary password file only after backend-specific path resolution succeeds.
	passwordFile, err := createNBDKitPasswordFile(password)
	if err != nil {
		return nil, fmt.Errorf("failed to create password file: %w", err)
	}

	// Match virt-v2v's VDDK nbdkit setup: verbose logging, datapath quieting,
	// threads, and the retry/blocksize/cow/multi-conn filter stack.
	caps := probeNBDKitCaps()
	nbdkitCmd := cmdbuilder.New().
		WithLogger(logger).
		SetEnv("LANG", "C").
		Flag("-U", socketPath).
		Add("--foreground").
		Add("--exit-with-parent").
		Add("-r").
		Add("--verbose").
		Flag("--threads", "16").
		Flag("-D", "nbdkit.backend.datapath=0")
	if nbdkitPlugin == "vddk" {
		nbdkitCmd.Flag("-D", "vddk.datapath=0").Flag("-D", "vddk.stats=1")
	}
	appendNBDKitV2VFilters(nbdkitCmd, caps)
	nbdkitCmd.
		Add(nbdkitPlugin).
		Add(fmt.Sprintf("server=%s", vcenterHost)).
		Add(fmt.Sprintf("user=%s", username)).
		SensitiveArg(fmt.Sprintf("password=+%s", passwordFile), "password=+***").
		Add(fmt.Sprintf("vm=moref=%s", vmMoref)).
		Add(fmt.Sprintf("snapshot=%s", snapshotMoref)).
		Add(fmt.Sprintf("file=%s", diskFile)).
		AddIf(nbdkitPlugin == "vddk", fmt.Sprintf("libdir=%s", vddkLibDir)).
		AddIf(thumbprint != "", fmt.Sprintf("thumbprint=%s", thumbprint))
	appendNBDKitV2VFilterArgs(nbdkitCmd, caps)

	if logger != nil {
		logger.WithFields(logrus.Fields{
			"socket_path":    socketPath,
			"vm_moref":       vmMoref,
			"snapshot_moref": snapshotMoref,
			"base_disk_path": baseDiskPath,
			"disk_path":      diskFile,
			"plugin":         nbdkitPlugin,
		}).Info("Starting nbdkit")
	}

	// nbdkit is a long-lived server process; Start() not Run().
	cmd := nbdkitCmd.Command(ctx, "nbdkit")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("failed to start nbdkit: %w", err)
	}

	// Wait a moment for nbdkit to start
	time.Sleep(2 * time.Second)

	// Check if process is still running
	// ProcessState is only set after Wait(), so we need to check the process directly
	if cmd.Process == nil {
		return nil, fmt.Errorf("nbdkit process is nil after start")
	}

	// Check if process has exited by sending signal 0 (doesn't kill, just checks)
	if err := cmd.Process.Signal(os.Signal(syscall.Signal(0))); err != nil {
		if logger != nil {
			logger.WithField("socket_path", socketPath).Error("nbdkit process exited immediately; see nbdkit output above")
		}
		return nil, fmt.Errorf("nbdkit process exited immediately; see nbdkit output above")
	}

	// Build NBD URL using Unix socket format (matching origin/main)
	nbdURL := fmt.Sprintf("nbd+unix:///?socket=%s", socketPath)

	return &NBDKitSession{
		NBDURL:       nbdURL,
		socketPath:   socketPath,
		passwordFile: passwordFile,
		cmd:          cmd,
		logger:       logger,
	}, nil
}

// Close stops the nbdkit process and cleans up
func (s *NBDKitSession) Close() {
	if s == nil {
		return
	}

	if s.cmd != nil && s.cmd.Process != nil {
		// Send SIGTERM first for graceful shutdown
		_ = s.cmd.Process.Signal(os.Interrupt)

		// Wait a bit for graceful shutdown
		done := make(chan error, 1)
		go func() {
			done <- s.cmd.Wait()
		}()

		select {
		case <-done:
			// Process exited gracefully
		case <-time.After(5 * time.Second):
			// Force kill if it doesn't exit
			_ = s.cmd.Process.Kill()
			_, _ = s.cmd.Process.Wait()
		}
	}

	// Clean up Unix socket file
	if s.socketPath != "" {
		_ = os.Remove(s.socketPath)
	}

	// Clean up password file
	if s.passwordFile != "" {
		_ = os.Remove(s.passwordFile)
	}
}

// WaitForReady waits for the NBD server to be ready by checking if the Unix socket exists
func (s *NBDKitSession) WaitForReady(timeout time.Duration) error {
	deadline := time.Now().Add(timeout)

	// First, verify the process is still running
	if s.cmd != nil && s.cmd.Process != nil {
		// Check if process is still alive
		if err := s.cmd.Process.Signal(os.Signal(syscall.Signal(0))); err != nil {
			return fmt.Errorf("nbdkit process died before NBD server was ready: %w", err)
		}
	}

	for time.Now().Before(deadline) {
		// Check if process is still running
		if s.cmd != nil && s.cmd.Process != nil {
			if err := s.cmd.Process.Signal(os.Signal(syscall.Signal(0))); err != nil {
				if s.logger != nil {
					s.logger.WithField("socket_path", s.socketPath).Error("nbdkit process died while waiting for NBD server; see nbdkit output above")
				}
				return fmt.Errorf("nbdkit process died while waiting for NBD server: %w; see nbdkit output above", err)
			}
		}

		// Check if Unix socket exists
		if _, err := os.Stat(s.socketPath); err == nil {
			// Socket file exists, wait briefly for NBD server to be ready
			// Note: VDDK does lazy init on first connection, which can cause cold-start issues
			// We handle this with retry logic in the inspection layer
			time.Sleep(2 * time.Second)
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}

	// Final check - did the process die?
	if s.cmd != nil && s.cmd.Process != nil {
		if err := s.cmd.Process.Signal(os.Signal(syscall.Signal(0))); err != nil {
			if s.logger != nil {
				s.logger.WithField("socket_path", s.socketPath).Error("nbdkit process died while waiting for NBD server; see nbdkit output above")
			}
			return fmt.Errorf("nbdkit process died: %w (NBD server not ready after %v); see nbdkit output above", err, timeout)
		}
	}

	if s.logger != nil {
		s.logger.WithField("socket_path", s.socketPath).Error("NBD server process running but socket not accessible; see nbdkit output above")
	}
	return fmt.Errorf("NBD server not ready after %v (process still running, but socket %s not accessible); see nbdkit output above", timeout, s.socketPath)
}

func bracketIPv6(host string) string {
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return "[" + host + "]"
	}
	return host
}

// createNBDKitPasswordFile creates a temporary file with the password for nbdkit
// nbdkit-vddk-plugin supports password=+file to read password securely from file
func createNBDKitPasswordFile(password string) (string, error) {
	tmpFile, err := os.CreateTemp("", "nbdkit-password-*")
	if err != nil {
		return "", fmt.Errorf("failed to create temporary password file: %w", err)
	}

	// Write password to file
	if _, err := tmpFile.WriteString(password); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpFile.Name())
		return "", fmt.Errorf("failed to write password to file: %w", err)
	}

	// Close the file
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpFile.Name())
		return "", fmt.Errorf("failed to close password file: %w", err)
	}

	// Set restrictive permissions (read-only for owner)
	if err := os.Chmod(tmpFile.Name(), 0600); err != nil {
		_ = os.Remove(tmpFile.Name())
		return "", fmt.Errorf("failed to set password file permissions: %w", err)
	}

	return tmpFile.Name(), nil
}
