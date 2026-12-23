// Package server assembles the HTTP server: route registry with mandatory
// policies, middleware (request IDs, security headers, access log, panic
// recovery, body limits), health endpoints and graceful shutdown.
package server

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/synt0x-lab/pentmax/internal/api/internalapi"
	"github.com/synt0x-lab/pentmax/internal/api/portalapi"
	"github.com/synt0x-lab/pentmax/internal/clientip"
	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/ratelimit"
)

const (
	patternHealthz = "GET /healthz"
	patternReadyz  = "GET /readyz"
	// API surfaces: catch-alls for paths without an endpoint.
	patternInternalAPI = "/api/internal/"
	patternPortalAPI   = "/api/portal/"
)

// ReadinessCheck reports whether a dependency (e.g. the database) is
// available. It must respect ctx cancellation.
type ReadinessCheck func(ctx context.Context) error

// Options are the optional parts of the server.
type Options struct {
	// SPA is the embedded frontend build (web.Dist()). When nil, no SPA
	// routes are registered and unknown paths answer 404.
	SPA fs.FS
	// Checks are run by GET /readyz.
	Checks []ReadinessCheck
	// Sessions resolves session cookies. Nil: nobody is signed in.
	Sessions SessionAuthenticator
	// Tokens manages personal API tokens and resolves them in requests.
	// Nil: no token is valid.
	Tokens TokenAdmin
	// TokenLimiterNow is the clock of the limit on failed token attempts
	// (tests); nil is time.Now.
	TokenLimiterNow func() time.Time
	// Auth signs users in and out. Nil: every sign-in fails.
	Auth Authenticator
	// LoginRate limits sign-in attempts per client address. The zero value
	// uses the configuration defaults.
	LoginRate LoginRate
	// LoginLimiterNow is the clock of the sign-in limiter (tests); nil is
	// time.Now.
	LoginLimiterNow func() time.Time
	// PortalRate limits the changes and report downloads of each portal
	// account (portalLimited). The zero value uses the
	// configuration defaults.
	PortalRate LoginRate
	// PortalLimiterNow is the clock of the portal limiter (tests); nil is
	// time.Now.
	PortalLimiterNow func() time.Time
	// SearchRate limits the searches of each user. The zero
	// value uses the configuration defaults.
	SearchRate LoginRate
	// SearchLimiterNow is the clock of the search limiter (tests); nil is
	// time.Now.
	SearchLimiterNow func() time.Time
	// Users administers users. Nil: no users exist.
	Users UserAdmin
	// Clients manages clients and contacts. Nil: no clients exist.
	Clients ClientAdmin
	// Engagements manages engagements and teams. Nil: none exist.
	Engagements EngagementAdmin
	// Scope manages the scope items of engagements. Nil: none exist.
	Scope ScopeAdmin
	// Files manages the files of engagements. Nil: none exist.
	Files FileAdmin
	// Evidence manages the evidence of findings and reports storage
	// usage. Nil: none exist.
	Evidence EvidenceAdmin
	// Rules manages the rules of engagement (authorizations, testing
	// windows, emergency contacts). Nil: none exist.
	Rules RulesAdmin
	// Lifecycle runs engagement transitions and purges. Nil: no engagement
	// exists for them.
	Lifecycle LifecycleAdmin
	// Retention is the retention setting the admin status shows;
	// the zero value shows the automatic purge as off.
	Retention RetentionConfig
	// AuditAnchor reads the audit chain head for the anchor download.
	// Nil: the route answers 404.
	AuditAnchor AuditAnchorReader
	// Disk reads the disk status. Nil: the route answers 404.
	Disk DiskMonitor
	// Backup reads the backup status. Nil: the route answers 404.
	Backup BackupMonitor
	// Sarif exports the findings of engagements. Nil: none exist.
	Sarif SarifExporter
	// Findings manages the findings of engagements. Nil: none exist.
	Findings FindingsAdmin
	// Library manages the finding library and lists the report locales.
	// Nil: the library is empty and only en is configured.
	Library LibraryAdmin
	// Settings reads and changes the organization settings. Nil: the
	// defaults, which cannot be changed.
	Settings SettingsAdmin
	// Renderer checks the renderer container. Nil: no renderer configured.
	Renderer RendererChecker
	// ReportTemplates manages report templates. Nil: none exist.
	ReportTemplates ReportTemplateAdmin
	// Reports manages report summaries and versions. Nil: no engagements.
	Reports ReportAdmin
	// Portal manages portal invitations and access and serves the portal's
	// reads. Nil: no contact can be invited and the portal shows nothing.
	Portal PortalAdmin
	// Questionnaires manages questionnaire templates and questionnaires.
	// Nil: none exist.
	Questionnaires QuestionnaireAdmin
	// Vault manages the credential vault.
	Vault VaultAdmin
	// Remediation manages the remediation status of findings. Nil: none
	// exist.
	Remediation RemediationAdmin
	// Retests manages retest rounds. Nil: none exist.
	Retests RetestAdmin
	// Imports reads tool output into imports. Nil: none exist.
	Imports ImportAdmin
	// Checklists manages checklist templates and checklists.
	// Nil: none exist.
	Checklists ChecklistAdmin
	// Search searches within the caller's scope. Nil: nothing is
	// found.
	Search Searcher
	// PasswordReset is the self-service password reset. Nil:
	// never available.
	PasswordReset PasswordResetter
	// PortalURL is the normalized portal.url (config.PortalOrigin); empty
	// when invitation links use the internal application's origin.
	PortalURL string
	// CVSSDefault is findings.cvss_default; empty uses the configuration
	// default.
	CVSSDefault string
	// TransferTimeout replaces the read/write timeouts for file uploads and
	// downloads (uploads.timeout); zero uses the configuration default.
	TransferTimeout time.Duration
	// Now is the clock for the re-authentication window (tests); nil is
	// time.Now.
	Now func() time.Time
}

// Server is the Pentmax HTTP server.
type Server struct {
	cfg          config.Server
	log          *slog.Logger
	router       *Router
	handler      http.Handler
	checks       []ReadinessCheck
	ready        atomic.Bool
	loginLimiter *ratelimit.Limiter
	// portalLimiter counts per portal account.
	portalLimiter *ratelimit.Limiter
	// searchLimiter counts searches per user.
	searchLimiter *ratelimit.Limiter
	// tokenLimiter counts failed API token attempts per client address,
	// with the sign-in rate.
	tokenLimiter *ratelimit.Limiter
}

// New builds the server and registers its routes. It panics on an invalid
// server.trusted_proxies value, which configuration validation rejects
// before.
func New(cfg config.Server, log *slog.Logger, opts Options) *Server {
	trusted, err := config.ParseTrustedProxies(cfg.TrustedProxies)
	if err != nil {
		panic("server: " + err.Error())
	}
	var sessions SessionAuthenticator = noAuth{}
	if opts.Sessions != nil {
		sessions = opts.Sessions
	}
	var authn Authenticator = noAuth{}
	if opts.Auth != nil {
		authn = opts.Auth
	}
	rate := opts.LoginRate
	if rate.Limit <= 0 || rate.Window <= 0 {
		def := config.Default().Auth
		rate = LoginRate{Limit: def.LoginRateLimit, Window: def.LoginRateWindow}
	}
	portalRate := opts.PortalRate
	if portalRate.Limit <= 0 || portalRate.Window <= 0 {
		def := config.Default().Portal
		portalRate = LoginRate{Limit: def.RateLimit, Window: def.RateWindow}
	}
	searchRate := opts.SearchRate
	if searchRate.Limit <= 0 || searchRate.Window <= 0 {
		def := config.Default().Search
		searchRate = LoginRate{Limit: def.RateLimit, Window: def.RateWindow}
	}

	s := &Server{
		cfg: cfg, log: log, router: NewRouter(), checks: opts.Checks,
		loginLimiter:  ratelimit.New(rate.Limit, rate.Window, opts.LoginLimiterNow),
		portalLimiter: ratelimit.New(portalRate.Limit, portalRate.Window, opts.PortalLimiterNow),
		searchLimiter: ratelimit.New(searchRate.Limit, searchRate.Window, opts.SearchLimiterNow),
		tokenLimiter:  ratelimit.New(rate.Limit, rate.Window, opts.TokenLimiterNow),
	}

	s.router.Handle(patternHealthz, policy.Public, http.HandlerFunc(s.handleHealthz))
	s.router.Handle(patternReadyz, policy.Public, http.HandlerFunc(s.handleReadyz))

	var users UserAdmin = noUsers{}
	if opts.Users != nil {
		users = opts.Users
	}
	var clientAdmin ClientAdmin = noClients{}
	if opts.Clients != nil {
		clientAdmin = opts.Clients
	}
	var engagementAdmin EngagementAdmin = noEngagements{}
	if opts.Engagements != nil {
		engagementAdmin = opts.Engagements
	}
	var scopeAdmin ScopeAdmin = noScope{}
	if opts.Scope != nil {
		scopeAdmin = opts.Scope
	}
	var fileAdmin FileAdmin = noFiles{}
	if opts.Files != nil {
		fileAdmin = opts.Files
	}
	var evidenceAdmin EvidenceAdmin = noEvidence{}
	if opts.Evidence != nil {
		evidenceAdmin = opts.Evidence
	}
	var rulesAdmin RulesAdmin = noRules{}
	if opts.Rules != nil {
		rulesAdmin = opts.Rules
	}
	var lifecycleAdmin LifecycleAdmin = noLifecycle{}
	if opts.Lifecycle != nil {
		lifecycleAdmin = opts.Lifecycle
	}
	var findingsAdmin FindingsAdmin = noFindings{}
	if opts.Findings != nil {
		findingsAdmin = opts.Findings
	}
	var sarifExporter SarifExporter = noSarif{}
	if opts.Sarif != nil {
		sarifExporter = opts.Sarif
	}
	var libraryAdmin LibraryAdmin = noLibrary{}
	if opts.Library != nil {
		libraryAdmin = opts.Library
	}
	var settingsAdmin SettingsAdmin = noSettings{}
	if opts.Settings != nil {
		settingsAdmin = opts.Settings
	}
	var reportTemplates ReportTemplateAdmin = noReportTemplates{}
	if opts.ReportTemplates != nil {
		reportTemplates = opts.ReportTemplates
	}
	var reportAdmin ReportAdmin = noReports{}
	if opts.Reports != nil {
		reportAdmin = opts.Reports
	}
	var questionnaireAdmin QuestionnaireAdmin = noQuestionnaires{}
	if opts.Questionnaires != nil {
		questionnaireAdmin = opts.Questionnaires
	}
	var vaultAdmin VaultAdmin = noVault{}
	if opts.Vault != nil {
		vaultAdmin = opts.Vault
	}
	var remediationAdmin RemediationAdmin = noRemediation{}
	if opts.Remediation != nil {
		remediationAdmin = opts.Remediation
	}
	var retestAdmin RetestAdmin = noRetests{}
	if opts.Retests != nil {
		retestAdmin = opts.Retests
	}
	var importAdmin ImportAdmin = noImports{}
	if opts.Imports != nil {
		importAdmin = opts.Imports
	}
	var checklistAdmin ChecklistAdmin = noChecklists{}
	if opts.Checklists != nil {
		checklistAdmin = opts.Checklists
	}
	var searcher Searcher = noSearch{}
	if opts.Search != nil {
		searcher = opts.Search
	}
	var tokenAdmin TokenAdmin = noTokens{}
	if opts.Tokens != nil {
		tokenAdmin = opts.Tokens
	}
	var portalAdmin PortalAdmin = noPortal{}
	if opts.Portal != nil {
		portalAdmin = opts.Portal
	}
	var resetter PasswordResetter = noReset{}
	if opts.PasswordReset != nil {
		resetter = opts.PasswordReset
	}
	cvssDefault := opts.CVSSDefault
	if cvssDefault == "" {
		cvssDefault = config.Default().Findings.CVSSDefault
	}
	transferTimeout := opts.TransferTimeout
	if transferTimeout <= 0 {
		transferTimeout = config.Default().Uploads.Timeout
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}

	files := &filesAPI{files: fileAdmin, timeout: transferTimeout, log: log}
	evidence := &evidenceAPI{evidence: evidenceAdmin, files: files, log: log}
	engagementsAPI := &engagementsAPI{engagements: engagementAdmin, log: log}
	internalSessions := newSessionAPI(identity.SurfaceInternal, authn, s.loginLimiter, rate, now, log)
	internal := &internalAPI{
		sessions:       internalSessions,
		reset:          &resetAPI{surface: identity.SurfaceInternal, svc: resetter, sessions: internalSessions, log: log},
		users:          &usersAPI{users: users, now: now, log: log},
		clients:        &clientsAPI{clients: clientAdmin, log: log},
		engagements:    engagementsAPI,
		lifecycle:      &lifecycleAPI{lifecycle: lifecycleAdmin, engagements: engagementsAPI, now: now, log: log},
		scope:          &scopeAPI{scope: scopeAdmin, log: log},
		files:          files,
		rules:          &rulesAPI{rules: rulesAdmin, files: files, log: log},
		findings:       &findingsAPI{findings: findingsAdmin, settings: settingsAdmin, cvssDefault: cvssDefault, log: log},
		sarif:          &sarifAPI{svc: sarifExporter, files: files, log: log},
		evidence:       evidence,
		library:        &libraryAPI{library: libraryAdmin, log: log},
		settings:       &settingsAPI{settings: settingsAdmin, now: now, log: log},
		renderer:       &rendererAPI{renderer: opts.Renderer, now: now},
		retention:      &retentionAPI{lifecycle: lifecycleAdmin, config: opts.Retention, now: now, log: log},
		auditAnchor:    &auditAnchorAPI{anchors: opts.AuditAnchor, log: log},
		disk:           &diskAPI{monitor: opts.Disk, log: log},
		backup:         &backupAPI{monitor: opts.Backup, log: log},
		templates:      &reportTemplatesAPI{templates: reportTemplates, files: files, log: log},
		reports:        &reportsAPI{reports: reportAdmin, settings: settingsAdmin, files: files, log: log},
		portal:         &portalAccessAPI{portal: portalAdmin, url: opts.PortalURL, now: now, log: log},
		questionnaires: &questionnairesAPI{svc: questionnaireAdmin, log: log},
		vault:          &vaultAPI{svc: vaultAdmin, now: now, log: log},
		remediation:    &remediationAPI{svc: remediationAdmin, log: log},
		retests:        &retestsAPI{svc: retestAdmin, evidence: evidence, log: log},
		imports:        &importsAPI{svc: importAdmin, files: files, log: log},
		checklists:     &checklistsAPI{svc: checklistAdmin, log: log},
		search:         &searchAPI{svc: searcher, log: log},
		tokens:         &tokensAPI{tokens: tokenAdmin, now: now, log: log},
	}
	mountAPI(s.router, internalPolicies, limitSearch(s.searchLimiter, log), func(m *apiMux) {
		internalapi.HandlerWithOptions(internal, internalapi.StdHTTPServerOptions{
			BaseURL: "/api/internal", BaseRouter: m, ErrorHandlerFunc: invalidParam,
		})
	})
	portalSessions := newSessionAPI(identity.SurfacePortal, authn, s.loginLimiter, rate, now, log)
	portal := &portalAPI{
		sessions: portalSessions,
		reset:    &resetAPI{surface: identity.SurfacePortal, svc: resetter, sessions: portalSessions, log: log},
		reads:    &portalReadsAPI{portal: portalAdmin, sessions: portalSessions, log: log},
	}
	portal.questionnaires = &portalQuestionnairesAPI{svc: questionnaireAdmin, reads: portal.reads, log: log}
	portal.vault = &portalVaultAPI{svc: vaultAdmin, reads: portal.reads, log: log}
	portal.remediation = &portalRemediationAPI{svc: remediationAdmin, reads: portal.reads, log: log}
	portal.retests = &portalRetestsAPI{svc: retestAdmin, reads: portal.reads, log: log}
	portal.reports = &portalReportsAPI{svc: reportAdmin, reads: portal.reads, files: files, log: log}
	mountAPI(s.router, portalPolicies, limitPortal(s.portalLimiter, log), func(m *apiMux) {
		portalapi.HandlerWithOptions(portal, portalapi.StdHTTPServerOptions{
			BaseURL: "/api/portal", BaseRouter: m, ErrorHandlerFunc: invalidParam,
		})
	})
	// Unknown API paths: 401 without a session, 404 with one, so anonymous
	// clients cannot probe which API routes exist.
	s.router.Handle(patternInternalAPI, policy.InternalUser, http.HandlerFunc(notFound))
	s.router.Handle(patternPortalAPI, policy.PortalUser, http.HandlerFunc(notFound))

	if opts.SPA != nil {
		registerSPA(s.router, opts.SPA)
	}

	s.handler = chain(s.router,
		withRequestID,
		withSecurityHeaders,
		withClientIP(clientip.NewResolver(trusted)),
		withAccessLog(log),
		withRecover(log),
		withMaxBody(cfg.MaxBodyBytes),
		withCSRFProtection,
		withSession(sessions, credentials{tokens: tokenAdmin, limiter: s.tokenLimiter, retryAfter: rate.Window / time.Duration(rate.Limit)}, log),
	)
	return s
}

// RunMaintenance runs periodic in-memory housekeeping until ctx ends.
func (s *Server) RunMaintenance(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.loginLimiter.Sweep()
			s.portalLimiter.Sweep()
			s.searchLimiter.Sweep()
			s.tokenLimiter.Sweep()
		}
	}
}

// Handler returns the complete HTTP handler including middleware.
func (s *Server) Handler() http.Handler {
	return s.handler
}

// Routes lists the registered routes and their policies.
func (s *Server) Routes() []Route {
	return s.router.Routes()
}

// httpServer returns a hardened http.Server.
func (s *Server) httpServer() *http.Server {
	return &http.Server{
		Addr:              s.cfg.ListenAddress,
		Handler:           s.handler,
		ReadHeaderTimeout: s.cfg.ReadHeaderTimeout,
		ReadTimeout:       s.cfg.ReadTimeout,
		WriteTimeout:      s.cfg.WriteTimeout,
		IdleTimeout:       s.cfg.IdleTimeout,
		MaxHeaderBytes:    s.cfg.MaxHeaderBytes,
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelWarn),
	}
}

// ListenAndServe listens on the configured address and serves until ctx is
// cancelled, then shuts down gracefully.
func (s *Server) ListenAndServe(ctx context.Context) error {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", s.cfg.ListenAddress)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", s.cfg.ListenAddress, err)
	}
	return s.Serve(ctx, ln)
}

// Serve serves on ln until ctx is cancelled, then marks the server not ready
// and shuts down gracefully within the configured shutdown timeout.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	srv := s.httpServer()

	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ln) }()

	s.ready.Store(true)
	s.log.InfoContext(ctx, "server started", slog.String("address", ln.Addr().String()))

	select {
	case err := <-errCh:
		s.ready.Store(false)
		return fmt.Errorf("http server: %w", err)
	case <-ctx.Done():
	}

	s.ready.Store(false)
	s.log.InfoContext(ctx, "shutting down", slog.Duration("timeout", s.cfg.ShutdownTimeout))

	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.cfg.ShutdownTimeout)
	defer cancel()

	shutdownErr := srv.Shutdown(shutdownCtx)
	if err := <-errCh; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("http server: %w", err)
	}
	if shutdownErr != nil {
		_ = srv.Close()
		return fmt.Errorf("graceful shutdown: %w", shutdownErr)
	}
	s.log.InfoContext(ctx, "server stopped")
	return nil
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// handleReadyz reports readiness. It reveals no details about failing
// dependencies to the (unauthenticated) caller; failures are logged.
func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	if !s.ready.Load() {
		writeProblem(w, r, http.StatusServiceUnavailable, "Not ready.")
		return
	}
	for _, check := range s.checks {
		if err := check(r.Context()); err != nil {
			s.log.WarnContext(r.Context(), "readiness check failed", slog.String("error", err.Error()))
			writeProblem(w, r, http.StatusServiceUnavailable, "Not ready.")
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
}

func notFound(w http.ResponseWriter, r *http.Request) {
	writeProblem(w, r, http.StatusNotFound, "")
}
