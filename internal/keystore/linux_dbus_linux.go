//go:build linux

package keystore

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	dbus "github.com/godbus/dbus/v5"
)

const (
	dbusSecretsService      = "org.freedesktop.secrets"
	dbusSecretsPath         = dbus.ObjectPath("/org/freedesktop/secrets")
	dbusServiceIface        = "org.freedesktop.Secret.Service"
	dbusCollectionIface     = "org.freedesktop.Secret.Collection"
	dbusItemIface           = "org.freedesktop.Secret.Item"
	dbusSessionIface        = "org.freedesktop.Secret.Session"
	dbusPromptIface         = "org.freedesktop.Secret.Prompt"
	dbusPropertiesIface     = "org.freedesktop.DBus.Properties"
	dbusLoginCollectionPath = dbus.ObjectPath("/org/freedesktop/secrets/collection/login")
)

// dbusSecret matches the Freedesktop Secret Service (oayays) wire layout.
type dbusSecret struct {
	Session     dbus.ObjectPath
	Parameters  []byte
	Value       []byte
	ContentType string
}

type dbusSecretServiceClient struct {
	conn    *dbus.Conn
	service dbus.BusObject
}

func dialDBusSecretService(ctx context.Context, address string) (secretServiceClient, error) {
	conn, err := dbus.Connect(address, dbus.WithContext(ctx))
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, context.DeadlineExceeded
		}
		return nil, absentSecretServiceError(err.Error())
	}
	return &dbusSecretServiceClient{
		conn:    conn,
		service: conn.Object(dbusSecretsService, dbusSecretsPath),
	}, nil
}

func (c *dbusSecretServiceClient) Close() error {
	return c.conn.Close()
}

// ResolveCollection resolves the `default` collection alias first (supporting
// GNOME Keyring, KWallet, and KeePassXC), falling back to the `login`
// collection only when no default alias is configured.
func (c *dbusSecretServiceClient) ResolveCollection(ctx context.Context) (string, error) {
	var path dbus.ObjectPath
	err := c.service.CallWithContext(ctx, dbusServiceIface+".ReadAlias", 0, "default").Store(&path)
	if err != nil {
		return "", classifyDBusError(ctx, "resolve default Secret Service collection", err)
	}
	if path != "" && path != "/" {
		return string(path), nil
	}

	var variant dbus.Variant
	err = c.service.CallWithContext(ctx, dbusPropertiesIface+".Get", 0, dbusServiceIface, "Collections").Store(&variant)
	if err != nil {
		return "", classifyDBusError(ctx, "list Secret Service collections", err)
	}
	if collections, ok := variant.Value().([]dbus.ObjectPath); ok && slices.Contains(collections, dbusLoginCollectionPath) {
		return string(dbusLoginCollectionPath), nil
	}
	return "", fmt.Errorf("%w: no default Secret Service collection is available", ErrUnavailable)
}

func (c *dbusSecretServiceClient) OpenSession(ctx context.Context) (string, error) {
	var output dbus.Variant
	var sessionPath dbus.ObjectPath
	err := c.service.CallWithContext(ctx, dbusServiceIface+".OpenSession", 0, "plain", dbus.MakeVariant("")).
		Store(&output, &sessionPath)
	if err != nil {
		return "", classifyDBusError(ctx, "open Secret Service session", err)
	}
	if sessionPath == "" || sessionPath == "/" {
		return "", fmt.Errorf("%w: Secret Service returned an empty session path", ErrUnavailable)
	}
	return string(sessionPath), nil
}

func (c *dbusSecretServiceClient) CloseSession(ctx context.Context, sessionPath string) error {
	if sessionPath == "" || sessionPath == "/" {
		return nil
	}
	return c.conn.Object(dbusSecretsService, dbus.ObjectPath(sessionPath)).
		CallWithContext(ctx, dbusSessionIface+".Close", 0).Err
}

func (c *dbusSecretServiceClient) Unlock(ctx context.Context, objectPath string) error {
	target := dbus.ObjectPath(objectPath)
	var unlocked []dbus.ObjectPath
	var prompt dbus.ObjectPath
	err := c.service.CallWithContext(ctx, dbusServiceIface+".Unlock", 0, []dbus.ObjectPath{target}).
		Store(&unlocked, &prompt)
	if err != nil {
		return classifyDBusError(ctx, "unlock Secret Service object", err)
	}
	if prompt != "" && prompt != "/" {
		result, err := c.runPrompt(ctx, prompt)
		if err != nil {
			return err
		}
		if extra, ok := result.Value().([]dbus.ObjectPath); ok {
			unlocked = append(unlocked, extra...)
		}
	}
	if !slices.Contains(unlocked, target) {
		return fmt.Errorf("%w: Secret Service collection or item remains locked", ErrUnavailable)
	}
	return nil
}

func (c *dbusSecretServiceClient) CreateItem(
	ctx context.Context,
	collectionPath, label string,
	attributes map[string]string,
	sessionPath, secret string,
) error {
	value := []byte(secret)
	defer clear(value)
	sec := dbusSecret{
		Session:     dbus.ObjectPath(sessionPath),
		Parameters:  []byte{},
		Value:       value,
		ContentType: "text/plain; charset=utf-8",
	}
	props := map[string]dbus.Variant{
		dbusItemIface + ".Label":      dbus.MakeVariant(label),
		dbusItemIface + ".Attributes": dbus.MakeVariant(attributes),
	}
	var item, prompt dbus.ObjectPath
	err := c.conn.Object(dbusSecretsService, dbus.ObjectPath(collectionPath)).
		CallWithContext(ctx, dbusCollectionIface+".CreateItem", 0, props, sec, true).
		Store(&item, &prompt)
	if err != nil {
		return classifyDBusError(ctx, "create Secret Service item", err)
	}
	if prompt != "" && prompt != "/" {
		if _, err := c.runPrompt(ctx, prompt); err != nil {
			return err
		}
	}
	return nil
}

func (c *dbusSecretServiceClient) SearchItems(
	ctx context.Context,
	collectionPath string,
	attributes map[string]string,
) ([]string, error) {
	var paths []dbus.ObjectPath
	err := c.conn.Object(dbusSecretsService, dbus.ObjectPath(collectionPath)).
		CallWithContext(ctx, dbusCollectionIface+".SearchItems", 0, attributes).
		Store(&paths)
	if err != nil {
		return nil, classifyDBusError(ctx, "search Secret Service items", err)
	}
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		if p != "" && p != "/" {
			out = append(out, string(p))
		}
	}
	return out, nil
}

func (c *dbusSecretServiceClient) GetSecret(ctx context.Context, itemPath, sessionPath string) (string, error) {
	var sec dbusSecret
	err := c.conn.Object(dbusSecretsService, dbus.ObjectPath(itemPath)).
		CallWithContext(ctx, dbusItemIface+".GetSecret", 0, dbus.ObjectPath(sessionPath)).
		Store(&sec)
	if err != nil {
		return "", classifyDBusError(ctx, "read Secret Service item", err)
	}
	defer clear(sec.Value)
	return string(sec.Value), nil
}

func (c *dbusSecretServiceClient) DeleteItem(ctx context.Context, itemPath string) error {
	var prompt dbus.ObjectPath
	err := c.conn.Object(dbusSecretsService, dbus.ObjectPath(itemPath)).
		CallWithContext(ctx, dbusItemIface+".Delete", 0).
		Store(&prompt)
	if err != nil {
		return classifyDBusError(ctx, "delete Secret Service item", err)
	}
	if prompt != "" && prompt != "/" {
		if _, err := c.runPrompt(ctx, prompt); err != nil {
			return err
		}
	}
	return nil
}

func (c *dbusSecretServiceClient) runPrompt(ctx context.Context, prompt dbus.ObjectPath) (dbus.Variant, error) {
	matchOpts := []dbus.MatchOption{
		dbus.WithMatchObjectPath(prompt),
		dbus.WithMatchInterface(dbusPromptIface),
	}
	if err := c.conn.AddMatchSignalContext(ctx, matchOpts...); err != nil {
		return dbus.Variant{}, classifyDBusError(ctx, "subscribe to Secret Service prompt", err)
	}
	defer func() {
		rmCtx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
		defer cancel()
		_ = c.conn.RemoveMatchSignalContext(rmCtx, matchOpts...)
	}()

	signals := make(chan *dbus.Signal, 4)
	c.conn.Signal(signals)
	defer c.conn.RemoveSignal(signals)

	if err := c.conn.Object(dbusSecretsService, prompt).
		CallWithContext(ctx, dbusPromptIface+".Prompt", 0, "").Err; err != nil {
		return dbus.Variant{}, classifyDBusError(ctx, "start Secret Service prompt", err)
	}

	for {
		select {
		case <-ctx.Done():
			dismissCtx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
			_ = c.conn.Object(dbusSecretsService, prompt).
				CallWithContext(dismissCtx, dbusPromptIface+".Dismiss", 0).Err
			cancel()
			return dbus.Variant{}, ctx.Err()
		case sig, ok := <-signals:
			if !ok {
				return dbus.Variant{}, fmt.Errorf("%w: D-Bus connection closed during Secret Service prompt", ErrUnavailable)
			}
			if sig.Path != prompt || sig.Name != dbusPromptIface+".Completed" {
				continue
			}
			if len(sig.Body) < 2 {
				return dbus.Variant{}, fmt.Errorf("%w: Secret Service prompt returned an invalid response", ErrUnavailable)
			}
			dismissed, okDismissed := sig.Body[0].(bool)
			result, okResult := sig.Body[1].(dbus.Variant)
			if !okDismissed || !okResult {
				return dbus.Variant{}, fmt.Errorf("%w: Secret Service prompt returned an unexpected payload", ErrUnavailable)
			}
			if dismissed {
				return dbus.Variant{}, fmt.Errorf("%w: Secret Service unlock prompt was dismissed", ErrUnavailable)
			}
			return result, nil
		}
	}
}

func classifyDBusError(ctx context.Context, action string, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	var dbusErr dbus.Error
	if errors.As(err, &dbusErr) {
		switch {
		case dbusErr.Name == "org.freedesktop.DBus.Error.ServiceUnknown",
			dbusErr.Name == "org.freedesktop.DBus.Error.NameHasNoOwner",
			strings.HasPrefix(dbusErr.Name, "org.freedesktop.DBus.Error.Spawn."):
			return absentSecretServiceError(dbusErr.Error())
		case dbusErr.Name == "org.freedesktop.DBus.Error.NoReply",
			dbusErr.Name == "org.freedesktop.DBus.Error.Timeout":
			return context.DeadlineExceeded
		case dbusErr.Name == "org.freedesktop.Secret.Error.IsLocked":
			return fmt.Errorf("%w: %s", ErrUnavailable, dbusErr.Error())
		case dbusErr.Name == "org.freedesktop.Secret.Error.NoSuchObject":
			return ErrNotFound
		}
	}
	lower := strings.ToLower(err.Error())
	if strings.Contains(lower, "locked") {
		return fmt.Errorf("%w: %s", ErrUnavailable, err.Error())
	}
	return fmt.Errorf("%s: %w", action, err)
}
