package main

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"runtime/debug"
	"strings"
	"time"

	"github.com/synt0x-lab/pentmax/internal/apitoken"
	"github.com/synt0x-lab/pentmax/internal/attachments"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/auth"
	"github.com/synt0x-lab/pentmax/internal/backup"
	"github.com/synt0x-lab/pentmax/internal/buildinfo"
	"github.com/synt0x-lab/pentmax/internal/checklist"
	"github.com/synt0x-lab/pentmax/internal/clients"
	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/db"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/diskmon"
	"github.com/synt0x-lab/pentmax/internal/engagements"
	"github.com/synt0x-lab/pentmax/internal/findings"
	"github.com/synt0x-lab/pentmax/internal/jobs"
	"github.com/synt0x-lab/pentmax/internal/library"
	"github.com/synt0x-lab/pentmax/internal/lifecycle"
	"github.com/synt0x-lab/pentmax/internal/logging"
	"github.com/synt0x-lab/pentmax/internal/mail"
	"github.com/synt0x-lab/pentmax/internal/mfa"
	"github.com/synt0x-lab/pentmax/internal/portal"
	"github.com/synt0x-lab/pentmax/internal/pwreset"
	"github.com/synt0x-lab/pentmax/internal/questionnaire"
	"github.com/synt0x-lab/pentmax/internal/remediation"
	"github.com/synt0x-lab/pentmax/internal/render"
	"github.com/synt0x-lab/pentmax/internal/reports"
	"github.com/synt0x-lab/pentmax/internal/retest"
	"github.com/synt0x-lab/pentmax/internal/roe"
	"github.com/synt0x-lab/pentmax/internal/sarif"
	"github.com/synt0x-lab/pentmax/internal/scope"
	"github.com/synt0x-lab/pentmax/internal/search"
	"github.com/synt0x-lab/pentmax/internal/server"
	"github.com/synt0x-lab/pentmax/internal/session"
	"github.com/synt0x-lab/pentmax/internal/settings"
	"github.com/synt0x-lab/pentmax/internal/storage"
	"github.com/synt0x-lab/pentmax/internal/templates"
	"github.com/synt0x-lab/pentmax/internal/toolimport"
	"github.com/synt0x-lab/pentmax/internal/useradmin"
	"github.com/synt0x-lab/pentmax/internal/vault"
	"github.com/synt0x-lab/pentmax/web"
)

const (
	// readinessTimeout bounds the database ping of GET /readyz.
	readinessTimeout = 2 * time.Second
	// maintenanceInterval is how often expired sessions and idle rate-limit
	// entries are removed.
	maintenanceInterval = 5 * time.Minute
	// sweepInterval is how often the storage backend is searched for blobs
	// without metadata. Each run lists the whole backend.
	sweepInterval = time.Hour
	// storageCheckTimeout bounds the start-up check of the storage backend.
	storageCheckTimeout = 30 * time.Second
	// retentionInterval is how often the retention loop looks for
	// engagements to purge.
	retentionInterval = time.Hour
)

// sweepGrace is how old a blob without metadata must be before the sweeper
// removes it: longer than any upload can take (its blob is stored before
// its metadata commits), with a margin.
func sweepGrace(uploadTimeout time.Duration) time.Duration {
	return 2*uploadTimeout + time.Hour
}

// diskLocations are the local directories the disk monitor watches:
// the volume backend's directory and the report templates. An
// S3 bucket has no free space to read; MySQL's data directory is in
// another container.
func diskLocations(cfg config.Config) []diskmon.Location {
	var locs []diskmon.Location
	if cfg.Storage.Backend == config.StorageVolume {
		locs = append(locs, diskmon.Location{Name: diskmon.LocationFiles, Path: cfg.Storage.Path})
	}
	return append(locs, diskmon.Location{Name: diskmon.LocationReportTemplates, Path: cfg.Reports.TemplatesPath})
}

// openFiles opens the storage backend, checks that it is usable and builds
// the attachment service. The returned function releases the backend.
func openFiles(ctx context.Context, cfg config.Config, pool *sql.DB, rec audit.Auditor, log *slog.Logger) (*attachments.Service, func() error, error) {
	keys, err := storage.KeyringFromConfig(cfg.Storage.Keys)
	if err != nil { // unreachable after validation; kept as a safety net
		return nil, nil, err
	}
	backend, closeBackend, err := storage.Open(cfg.Storage)
	if err != nil {
		return nil, nil, err
	}
	checkCtx, cancel := context.WithTimeout(ctx, storageCheckTimeout)
	defer cancel()
	if err := backend.Check(checkCtx); err != nil {
		_ = closeBackend()
		return nil, nil, err
	}
	log.InfoContext(ctx, "file storage ready",
		slog.String("storage_backend", backend.Name()),
		slog.String("storage_key_id", keys.CurrentKeyID()),
		slog.Int64("uploads_max_bytes", cfg.Uploads.MaxBytes),
		slog.Duration("uploads_timeout", cfg.Uploads.Timeout),
		slog.Int64("uploads_engagement_quota_bytes", cfg.Uploads.EngagementQuotaBytes),
	)
	svc := attachments.New(attachments.Options{
		DB: pool, Audit: rec, Keys: keys, Backend: backend, MaxBytes: cfg.Uploads.MaxBytes,
		Quota: cfg.Uploads.EngagementQuotaBytes, UploadTimeout: cfg.Uploads.Timeout, Log: log,
	})
	return svc, closeBackend, nil
}

// templateSweepGrace keeps the startup sweep away from files of uploads
// that another instance is committing right now.
const templateSweepGrace = time.Hour

// openTemplates opens the report template directory, removes
// files without a version and installs the built-in templates.
func openTemplates(ctx context.Context, cfg config.Config, pool *sql.DB, rec audit.Auditor, locales []string,
	renderer templates.Renderer, slot render.Slot, log *slog.Logger,
) (*templates.Service, func() error, error) {
	dir, err := storage.OpenVolume(cfg.Reports.TemplatesPath)
	if err != nil {
		return nil, nil, err
	}
	checkCtx, cancel := context.WithTimeout(ctx, storageCheckTimeout)
	defer cancel()
	if err := dir.Check(checkCtx); err != nil {
		_ = dir.Close()
		return nil, nil, err
	}
	svc := templates.New(templates.Options{
		DB: pool, Audit: rec, Store: dir, MaxBytes: cfg.Reports.TemplateMaxBytes, Locales: locales,
		Renderer: renderer, MaxBundleBytes: cfg.Renderer.MaxBundleBytes, Slot: slot, InUse: reports.TemplateInUse(pool), Log: log,
	})
	if n, err := svc.SweepOrphans(ctx, time.Now().Add(-templateSweepGrace)); err != nil {
		log.WarnContext(ctx, "report template sweep failed", slog.String("error", err.Error()))
	} else if n > 0 {
		log.InfoContext(ctx, "report template files without a version removed", slog.Int("removed", n))
	}
	if err := svc.InstallBuiltins(ctx); err != nil {
		_ = dir.Close()
		return nil, nil, err
	}
	log.InfoContext(ctx, "report templates ready", slog.Int64("template_max_bytes", cfg.Reports.TemplateMaxBytes))
	return svc, dir.Close, nil
}

// runServe loads and validates the configuration and runs the HTTP server
// until ctx is cancelled. It refuses to start on any configuration error, if
// the database is unreachable or misconfigured, or if the schema version
// differs from the migrations embedded in the binary.
// mailWorkers is the number of messages sent at the same time.
const mailWorkers = 2

// openMail returns the mail service, or nil when mail.smtp_host is empty.
// Links go to the first WebAuthn origin, portal links to
// portal.url when it is set.
func openMail(ctx context.Context, cfg config.Config, pool *sql.DB, internalOrigin, portalURL string, log *slog.Logger) (*mail.Service, error) {
	if !cfg.Mail.Enabled() {
		log.InfoContext(ctx, "outbound mail not configured (mail.smtp_host): no password reset; invitation links are shown to admins")
		return nil, nil
	}
	sender, err := mail.NewSMTP(cfg.Mail)
	if err != nil {
		return nil, err
	}
	portalOrigin := internalOrigin
	if portalURL != "" {
		portalOrigin = portalURL
	}
	svc, err := mail.New(mail.Options{
		DB: pool, Sender: sender, From: cfg.Mail.From, InternalOrigin: internalOrigin, PortalOrigin: portalOrigin, Log: log,
	})
	if err != nil {
		return nil, err
	}
	// Not contacted at start-up: the mail server may be down for a while;
	// deliveries retry and log their failures.
	log.InfoContext(ctx, "outbound mail configured",
		slog.String("mail_smtp_host", cfg.Mail.SMTPHost), slog.Int("mail_smtp_port", cfg.Mail.SMTPPort),
		slog.String("mail_tls", cfg.Mail.TLS), slog.String("mail_connect_address", cfg.Mail.ConnectAddress),
		slog.String("mail_link_origin", internalOrigin), slog.String("mail_portal_origin", portalOrigin))
	return svc, nil
}

func runServe(ctx context.Context, args []string, e env) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(e.stderr)
	configFile := fs.String("config", "", "path to the YAML configuration file (default: $"+config.EnvConfigFile+")")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintf(e.stderr, "pentmax serve: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return exitUsage
	}

	cfg, err := loadConfig(*configFile, e.environ, config.PurposeServe)
	if err != nil {
		printConfigError(e, err)
		return exitConfig
	}

	level, err := logging.ParseLevel(cfg.Log.Level)
	if err != nil { // unreachable after validation; kept as a safety net
		printConfigError(e, err)
		return exitConfig
	}
	log, err := logging.New(e.stdout, logging.Format(cfg.Log.Format), level)
	if err != nil {
		printConfigError(e, err)
		return exitConfig
	}

	info := buildinfo.Get()
	// Log an explicit allow-list of settings; never the whole struct.
	log.InfoContext(ctx, "starting pentmax",
		slog.String("version", info.Version),
		slog.String("revision", info.Revision),
		slog.String("listen_address", cfg.Server.ListenAddress),
		slog.String("log_level", cfg.Log.Level),
		slog.String("database_host", cfg.Database.Host),
		slog.String("database_name", cfg.Database.Name),
		slog.String("database_app_user", cfg.Database.AppUser),
		slog.String("database_tls", cfg.Database.TLS),
		slog.String("trusted_proxies", cfg.Server.TrustedProxies),
		slog.Duration("session_idle_timeout", cfg.Session.IdleTimeout),
		slog.Duration("session_absolute_timeout", cfg.Session.AbsoluteTimeout),
		slog.Int("retention_evidence_days", cfg.Retention.EvidenceDays),
		slog.Bool("retention_dry_run", cfg.Retention.DryRun),
		slog.String("storage_backend", cfg.Storage.Backend),
	)

	// The bounded memory peaks must fit GOMEMLIMIT.
	if err := checkMemoryBudget(debug.SetMemoryLimit(-1), cfg); err != nil {
		log.ErrorContext(ctx, "memory budget exceeded, refusing to start", slog.String("error", err.Error()))
		return exitConfig
	}

	pool, err := db.Open(ctx, cfg.Database, db.RoleApp, log)
	if err != nil {
		log.ErrorContext(ctx, "database unavailable, refusing to start", slog.String("error", err.Error()))
		return exitError
	}
	defer func() { _ = pool.Close() }()

	// Refuse to run on a schema this binary does not know exactly.
	if err := db.CheckSchema(ctx, pool); err != nil {
		log.ErrorContext(ctx, "database schema check failed, refusing to start", slog.String("error", err.Error()))
		return exitError
	}
	schemaVersion, err := db.LatestVersion()
	if err != nil {
		log.ErrorContext(ctx, "reading embedded migrations failed", slog.String("error", err.Error()))
		return exitError
	}
	instance, err := db.EnsureInstance(ctx, store.New(pool))
	if err != nil {
		log.ErrorContext(ctx, "database initialization failed", slog.String("error", err.Error()))
		return exitError
	}
	log.InfoContext(ctx, "database ready",
		slog.Int64("schema_version", schemaVersion),
		slog.String("instance_id", instance.ID.String()),
	)

	spa := web.Dist()
	if !web.Built(spa) {
		log.WarnContext(ctx, "web interface not built into this binary; SPA routes answer 503 (run 'task build')")
	}

	sessions := session.NewManager(pool, session.Config{
		IdleTimeout:     cfg.Session.IdleTimeout,
		AbsoluteTimeout: cfg.Session.AbsoluteTimeout,
	}, nil)
	keys, err := audit.KeyringFromConfig(cfg.Audit.Keys)
	if err != nil { // unreachable after validation; kept as a safety net
		log.ErrorContext(ctx, "audit keys unusable, refusing to start", slog.String("error", err.Error()))
		return exitError
	}
	auditRec := audit.New(audit.Options{
		DB: pool, Keys: keys, Log: log, Forward: cfg.Audit.Forward == config.AuditForwardLog,
	})
	disk := diskmon.New(diskmon.Options{
		Locations: diskLocations(cfg), DB: pool, MinFreePercent: cfg.Monitoring.MinFreePercent, Log: log,
	})
	backups := backup.NewMonitor(backup.MonitorOptions{DB: pool, MaxAge: cfg.Backup.MaxAge, Log: log})
	log.InfoContext(ctx, "audit log ready",
		slog.String("audit_forward", cfg.Audit.Forward),
		slog.String("audit_key_id", keys.CurrentKeyID()),
	)
	mfaKeys, err := mfa.KeyringFromConfig(cfg.MFA.Keys)
	if err != nil { // unreachable after validation; kept as a safety net
		log.ErrorContext(ctx, "MFA keys unusable, refusing to start", slog.String("error", err.Error()))
		return exitError
	}
	origins, err := config.ParseWebAuthnOrigins(cfg.MFA.WebAuthnRPID, cfg.MFA.WebAuthnOrigins)
	if err != nil { // unreachable after validation
		log.ErrorContext(ctx, "invalid WebAuthn origins", slog.String("error", err.Error()))
		return exitError
	}
	factors, err := mfa.NewService(mfa.Options{
		DB: pool, Keys: mfaKeys, Issuer: cfg.MFA.Issuer, RPID: cfg.MFA.WebAuthnRPID, Origins: origins,
	})
	if err != nil {
		log.ErrorContext(ctx, "MFA unusable, refusing to start", slog.String("error", err.Error()))
		return exitError
	}
	log.InfoContext(ctx, "multi-factor authentication ready",
		slog.String("mfa_key_id", mfaKeys.CurrentKeyID()),
		slog.String("webauthn_rp_id", cfg.MFA.WebAuthnRPID),
		slog.String("webauthn_origins", strings.Join(origins, ",")),
	)
	authn := auth.NewService(auth.Options{
		DB:       pool,
		Hasher:   auth.NewHasher(),
		Sessions: sessions,
		Throttle: auth.ThrottleConfig{
			MaxFailures: cfg.Auth.LoginMaxFailures,
			Lockout:     cfg.Auth.LoginLockout,
			LockoutMax:  cfg.Auth.LoginLockoutMax,
		},
		TemporaryPasswordTTL: cfg.Auth.TemporaryPasswordTTL,
		Audit:                auditRec,
		MFA:                  factors,
		Log:                  log,
	})
	users := useradmin.New(useradmin.Options{DB: pool, Auth: authn, Audit: auditRec})
	tokens := apitoken.New(apitoken.Options{DB: pool, Audit: auditRec, Config: apitoken.Config{
		DefaultLifetime: cfg.Tokens.DefaultLifetime, MaxLifetime: cfg.Tokens.MaxLifetime, MaxPerUser: cfg.Tokens.MaxPerUser,
	}})
	clientAdmin := clients.New(clients.Options{DB: pool, Audit: auditRec})
	portalURL := ""
	if cfg.Portal.URL != "" {
		if portalURL, err = config.PortalOrigin(cfg.Portal.URL, &cfg.MFA); err != nil { // unreachable after validation
			log.ErrorContext(ctx, "invalid portal.url", slog.String("error", err.Error()))
			return exitError
		}
	}
	mailer, err := openMail(ctx, cfg, pool, origins[0], portalURL, log)
	if err != nil {
		log.ErrorContext(ctx, "mail unusable, refusing to start", slog.String("error", err.Error()))
		return exitError
	}
	resets := pwreset.New(pwreset.Options{
		DB: pool, Audit: auditRec, Auth: authn, Mail: mailer, TTL: cfg.Auth.PasswordResetTTL, Log: log,
	})
	portalAdmin := portal.New(portal.Options{
		DB: pool, Audit: auditRec, Auth: authn, Sessions: sessions, Mail: mailer, TTL: cfg.Portal.InvitationTTL, Log: log,
	})
	// Validated with the configuration; parsed again for the list.
	locales, err := config.ParseLocales(cfg.Reports.Locales)
	if err != nil {
		log.ErrorContext(ctx, "invalid report locales", slog.String("error", err.Error()))
		return exitError
	}
	scopeAdmin := scope.New(scope.Options{DB: pool, Audit: auditRec})
	questionnaireAdmin := questionnaire.New(questionnaire.Options{DB: pool, Audit: auditRec})
	vaultKeys, err := vault.KeyringFromConfig(cfg.Vault.Keys)
	if err != nil { // unreachable after validation; kept as a safety net
		log.ErrorContext(ctx, "vault keys unusable, refusing to start", slog.String("error", err.Error()))
		return exitError
	}
	vaultAdmin := vault.New(vault.Options{DB: pool, Audit: auditRec, Keys: vaultKeys, Mail: mailer})
	log.InfoContext(ctx, "credential vault ready", slog.String("vault_key_id", vaultKeys.CurrentKeyID()))
	files, closeStorage, err := openFiles(ctx, cfg, pool, auditRec, log)
	if err != nil {
		log.ErrorContext(ctx, "file storage unusable, refusing to start", slog.String("error", err.Error()))
		return exitError
	}
	defer func() { _ = closeStorage() }()
	engagementAdmin := engagements.New(engagements.Options{DB: pool, Audit: auditRec, Locales: locales, Blobs: files})
	rules := roe.New(roe.Options{DB: pool, Audit: auditRec, Blobs: files})
	lifecycleAdmin := lifecycle.New(lifecycle.Options{DB: pool, Audit: auditRec, Keys: keys, Blobs: files, Log: log})
	findingAdmin := findings.New(findings.Options{DB: pool, Audit: auditRec, Keys: keys, Blobs: files})
	remediationAdmin := remediation.New(remediation.Options{DB: pool, Audit: auditRec, Keys: keys})
	retestAdmin := retest.New(retest.Options{DB: pool, Audit: auditRec, Keys: keys})
	importAdmin := toolimport.New(toolimport.Options{
		DB: pool, Audit: auditRec, Findings: findingAdmin, MaxBytes: cfg.Imports.MaxBytes, Log: log,
	})
	checklistAdmin := checklist.New(checklist.Options{DB: pool, Audit: auditRec})
	// Built-in checklist templates: installed or updated at every
	// start; a failure is a broken release, so serve refuses to start.
	if err := checklistAdmin.InstallBuiltins(ctx, log); err != nil {
		log.ErrorContext(ctx, "built-in checklist templates could not be installed, refusing to start", slog.String("error", err.Error()))
		return exitError
	}
	libraryAdmin := library.New(library.Options{DB: pool, Audit: auditRec, Locales: locales})
	settingsAdmin := settings.New(settings.Options{DB: pool, Audit: auditRec})
	var rendererCheck server.RendererChecker
	var renderer templates.Renderer
	if client, err := render.NewClientFromConfig(cfg.Renderer); err != nil { // unreachable after validation
		log.ErrorContext(ctx, "invalid renderer configuration", slog.String("error", err.Error()))
		return exitError
	} else if client != nil {
		rendererCheck = client
		renderer = client
		// Not contacted at start-up: the renderer may start later; the admin
		// status page and `pentmax renderer check` test the connection.
		log.InfoContext(ctx, "renderer configured", slog.String("renderer_url", cfg.Renderer.URL),
			slog.Duration("renderer_timeout", cfg.Renderer.Timeout))
	} else {
		log.WarnContext(ctx, "no renderer configured (renderer.url); reports cannot be rendered")
	}
	// One render slot for report renders and template previews: the memory
	// budget counts one render.
	renderSlot := render.NewSlot()
	reportTemplates, closeTemplates, err := openTemplates(ctx, cfg, pool, auditRec, locales, renderer, renderSlot, log)
	if err != nil {
		log.ErrorContext(ctx, "report templates unusable, refusing to start", slog.String("error", err.Error()))
		return exitError
	}
	defer func() { _ = closeTemplates() }()
	reportAdmin := reports.New(reports.Options{
		DB: pool, Audit: auditRec, Keys: keys, Files: files, Templates: reportTemplates, Renderer: renderer,
		MaxBundleBytes: cfg.Renderer.MaxBundleBytes, MaxOutputBytes: cfg.Renderer.MaxOutputBytes, Slot: renderSlot, Log: log,
		Mail: mailer,
	})
	// The job worker runs the report render jobs,
	// jobs.workers at a time; a renderer busy with another bundle makes a
	// render retry later.
	worker := jobs.NewWorker(pool, jobs.Options{Concurrency: cfg.Jobs.Workers, Log: log})
	worker.Handle(reports.JobKind, reportAdmin.Render)
	// Mail has its own worker, so that a render that takes minutes does not
	// hold back a password reset link. Registered with mail off as
	// well: jobs queued before a configuration change then fail instead of
	// waiting for ever.
	mailWorker := jobs.NewWorker(pool, jobs.Options{Concurrency: mailWorkers, Log: log})
	mailWorker.Handle(mail.JobKind, mailer.Send)
	mailWorker.Handle(pwreset.JobKind, resets.HandleRequest)

	srv := server.New(cfg.Server, log, server.Options{
		SPA:             spa,
		Checks:          []server.ReadinessCheck{db.PingCheck(pool, readinessTimeout)},
		Sessions:        sessions,
		Tokens:          tokens,
		Auth:            authn,
		Users:           users,
		Clients:         clientAdmin,
		Engagements:     engagementAdmin,
		Scope:           scopeAdmin,
		Files:           files,
		Evidence:        files,
		Lifecycle:       lifecycleAdmin,
		Retention:       server.RetentionConfig{EvidenceDays: cfg.Retention.EvidenceDays, DryRun: cfg.Retention.DryRun},
		AuditAnchor:     auditRec,
		Disk:            disk,
		Backup:          backups,
		Rules:           rules,
		Findings:        findingAdmin,
		Sarif:           sarif.New(sarif.ServiceOptions{DB: pool, Audit: auditRec, Version: info.Version}),
		Library:         libraryAdmin,
		Settings:        settingsAdmin,
		Renderer:        rendererCheck,
		ReportTemplates: reportTemplates,
		Reports:         reportAdmin,
		Portal:          portalAdmin,
		PasswordReset:   resets,
		Questionnaires:  questionnaireAdmin,
		Vault:           vaultAdmin,
		Remediation:     remediationAdmin,
		Retests:         retestAdmin,
		Imports:         importAdmin,
		Checklists:      checklistAdmin,
		Search:          search.New(pool),
		PortalURL:       portalURL,
		CVSSDefault:     cfg.Findings.CVSSDefault,
		TransferTimeout: cfg.Uploads.Timeout,
		LoginRate:       server.LoginRate{Limit: cfg.Auth.LoginRateLimit, Window: cfg.Auth.LoginRateWindow},
		PortalRate:      server.LoginRate{Limit: cfg.Portal.RateLimit, Window: cfg.Portal.RateWindow},
		SearchRate:      server.LoginRate{Limit: cfg.Search.RateLimit, Window: cfg.Search.RateWindow},
	})

	maintCtx, stopMaint := context.WithCancel(ctx)
	defer stopMaint()
	go sessions.RunCleanup(maintCtx, maintenanceInterval, log)
	go tokens.RunCleanup(maintCtx, maintenanceInterval, log)
	go authn.RunCleanup(maintCtx, maintenanceInterval)
	go factors.RunCleanup(maintCtx, maintenanceInterval, log)
	go portalAdmin.RunCleanup(maintCtx, maintenanceInterval)
	go resets.RunCleanup(maintCtx, maintenanceInterval)
	go vaultAdmin.RunExpiry(maintCtx, maintenanceInterval, log)
	go importAdmin.RunCleanup(maintCtx, maintenanceInterval)
	go srv.RunMaintenance(maintCtx, maintenanceInterval)
	go files.RunSweeper(maintCtx, sweepInterval, sweepGrace(cfg.Uploads.Timeout))
	go jobs.RunCleanup(maintCtx, pool, sweepInterval, cfg.Jobs.Retention, log)
	// A dated anchor in the log every day, with or without events.
	go auditRec.RunCheckpoints(maintCtx, audit.CheckpointInterval)
	go lifecycleAdmin.RunRetention(maintCtx, retentionInterval, cfg.Retention.EvidenceDays, cfg.Retention.DryRun)
	go disk.Run(maintCtx, diskmon.CheckInterval)
	// Warns while backups are overdue; the backups themselves are
	// made by `pentmax backup create` from outside the server.
	go backups.Run(maintCtx, backup.CheckInterval)
	// Stopped with the other loops: a render cut short by the shutdown goes
	// back to the queue without counting as an attempt.
	go worker.Run(maintCtx)
	go mailWorker.Run(maintCtx)

	if err := srv.ListenAndServe(ctx); err != nil {
		log.ErrorContext(ctx, "server failed", slog.String("error", err.Error()))
		return exitError
	}
	return exitOK
}

// loadConfig resolves the configuration file (flag, then PENTMAX_CONFIG),
// loads and validates the configuration for the given purpose.
func loadConfig(file string, environ []string, purpose config.Purpose) (config.Config, error) {
	cfg, err := loadConfigUnvalidated(file, environ)
	if err != nil {
		return config.Config{}, err
	}
	if err := cfg.Validate(purpose); err != nil {
		return config.Config{}, err
	}
	return cfg, nil
}

// loadConfigUnvalidated resolves the configuration file (flag, then
// PENTMAX_CONFIG) and loads it without semantic validation; unknown keys
// and variables are still rejected by config.Load.
func loadConfigUnvalidated(file string, environ []string) (config.Config, error) {
	if file == "" {
		file = lookupEnv(environ, config.EnvConfigFile)
	}
	return config.Load(config.Source{File: file, Environ: environ})
}

// printConfigError prints one problem per line. Configuration errors never
// contain secret values (enforced by the config package's tests).
func printConfigError(e env, err error) {
	_, _ = fmt.Fprintln(e.stderr, "pentmax: invalid configuration, refusing to start:")
	for line := range strings.SplitSeq(err.Error(), "\n") {
		_, _ = fmt.Fprintln(e.stderr, "  - "+line)
	}
}

// lookupEnv returns the last value of key in environ, or "".
func lookupEnv(environ []string, key string) string {
	var v string
	for _, kv := range environ {
		if k, val, ok := strings.Cut(kv, "="); ok && k == key {
			v = val
		}
	}
	return v
}
