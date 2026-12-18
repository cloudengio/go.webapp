// Copyright 2025 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

// Package passkeys provides support for creating and authenticating WebAuthn passkeys.
package passkeys

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"cloudeng.io/webapp/cookies"
	"cloudeng.io/webapp/jsonapi"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// WebAuthn defines the subset of webauthn.WebAuthn used by this package.
type WebAuthn interface {
	BeginMediatedRegistration(user webauthn.User, mediation protocol.CredentialMediationRequirement, opts ...webauthn.RegistrationOption) (creation *protocol.CredentialCreation, session *webauthn.SessionData, err error)
	FinishRegistration(user webauthn.User, session webauthn.SessionData, r *http.Request) (*webauthn.Credential, error)
	BeginDiscoverableMediatedLogin(mediation protocol.CredentialMediationRequirement, opts ...webauthn.LoginOption) (*protocol.CredentialAssertion, *webauthn.SessionData, error)
	FinishPasskeyLogin(handler webauthn.DiscoverableUserHandler, session webauthn.SessionData, request *http.Request) (user webauthn.User, credential *webauthn.Credential, err error)
}

// ErrAlreadyRegistered may be returned, possibly wrapped, by an
// EmailValidator to refuse an email address that is already registered,
// which the Handler reports as a conflict rather than as a bad request.
var ErrAlreadyRegistered = errors.New("passkeys: already registered")

// ErrRegistrationRefused may be returned, possibly wrapped, by a
// RegistrantFunc or RegistrationStore.StoreRegistered to refuse a
// registration that the application does not allow, eg. one whose sign-up
// has expired or was already used. The Handler reports it as
// http.StatusForbidden.
var ErrRegistrationRefused = errors.New("passkeys: registration refused")

// Registrant identifies the user who is beginning to register, as
// determined by the application rather than by the client, see
// WithRegistrant.
type Registrant struct {
	Email       string
	DisplayName string
	// Ticket is an opaque value that is kept with the registration
	// ceremony's state and passed to RegistrationStore.StoreRegistered
	// when the ceremony finishes, eg. the digest of a verified sign-up's
	// token. Since it is stored with the ceremony's state it should not be
	// a secret that is useful by itself.
	Ticket string
}

// RegistrantFunc determines who is registering from the request that begins
// a registration and its parsed body. An error wrapping
// ErrRegistrationRefused is reported as http.StatusForbidden, one wrapping
// ErrAlreadyRegistered as http.StatusConflict, and any other as
// http.StatusInternalServerError.
type RegistrantFunc func(ctx context.Context, r *http.Request, req BeginRegistrationRequest) (Registrant, error)

// EmailValidator defines an interface for validating the email address
// supplied when a user begins to register. An error refuses the
// registration: one wrapping ErrAlreadyRegistered with http.StatusConflict,
// any other with http.StatusBadRequest.
type EmailValidator interface {
	Validate(ctx context.Context, email string) error
}

// Handler provides http Handlers that implement passkey registration and authentication
// using the WebAuthn protocol. These endpoints accept JSON requests and responses.
type Handler struct {
	w    WebAuthn
	sm   SessionManager
	um   UserDatabase
	lm   LoginManager
	opts options
}

type options struct {
	logger               *slog.Logger
	sessionCookie        cookies.ScopeAndDuration
	emailValidator       EmailValidator
	mediationRequirement protocol.CredentialMediationRequirement
	registrationOptions  []webauthn.RegistrationOption
	newUserID            func(context.Context) (UserID, error)
	registrant           RegistrantFunc
	loginOnRegistration  bool
}

// HandlerOption represents an option for configuring the Handler.
type HandlerOption func(*options)

// WithLogger sets the logger for the handler.
// The default is discard log output.
func WithLogger(logger *slog.Logger) HandlerOption {
	return func(o *options) {
		o.logger = logger
	}
}

// WithEmailValidator sets the email validator for the handler.
func WithEmailValidator(validator EmailValidator) HandlerOption {
	return func(o *options) {
		o.emailValidator = validator
	}
}

// WithMediation sets the mediation requirement for the handler.
func WithMediation(mediation protocol.CredentialMediationRequirement) HandlerOption {
	return func(o *options) {
		o.mediationRequirement = mediation
	}
}

// WithRegistrationOptions sets the registration options for the handler.
func WithRegistrationOptions(opts ...webauthn.RegistrationOption) HandlerOption {
	return func(o *options) {
		o.registrationOptions = slices.Clone(opts)
	}
}

// WithNewUserID sets the function that chooses the ID of a user who begins
// to register, eg. by allocating the primary key of their record. The
// default is NewRandomUserID. See UserID for what is required of an ID.
func WithNewUserID(fn func(context.Context) (UserID, error)) HandlerOption {
	return func(o *options) {
		o.newUserID = fn
	}
}

// WithRegistrant sets the function that determines who is registering,
// in place of the email address and display name sent by the client. It
// allows an application to require that registration follow a step of its
// own, such as verifying the email address, and with RegistrationStore to
// complete that step atomically with storing the new user. An EmailValidator
// is applied to the email address it returns.
func WithRegistrant(fn RegistrantFunc) HandlerOption {
	return func(o *options) {
		o.registrant = fn
	}
}

// WithLoginOnRegistration logs in a user who finishes registering, by calling
// the LoginManager's UserAuthenticated, so that they are not asked to use
// the passkey they have just created straight away.
func WithLoginOnRegistration(login bool) HandlerOption {
	return func(o *options) {
		o.loginOnRegistration = login
	}
}

// WithSessionCookieScopeAndDuration sets the session cookie's scope (domain, path)
// and duration.
func WithSessionCookieScopeAndDuration(ck cookies.ScopeAndDuration) HandlerOption {
	return func(o *options) {
		o.sessionCookie = ck
	}
}

// NewHandler creates a new passkeys handler with the provided WebAuthn
// implementation, session and user managers.
func NewHandler(w WebAuthn, sm SessionManager, um UserDatabase, lm LoginManager, opts ...HandlerOption) *Handler {
	h := &Handler{
		w:  w,
		um: um,
		sm: sm,
		lm: lm,
	}
	for _, fn := range opts {
		fn(&h.opts)
	}
	h.opts.sessionCookie = h.opts.sessionCookie.SetDefaults("", "/", 10*time.Minute)
	if h.opts.logger == nil {
		h.opts.logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	if h.opts.newUserID == nil {
		h.opts.newUserID = func(context.Context) (UserID, error) { return NewRandomUserID() }
	}

	return h
}

// BeginRegistrationEndpoint represents the endpoint for beginning the registration process.
var BeginRegistrationEndpoint = jsonapi.Endpoint[
	BeginRegistrationRequest,
	*protocol.PublicKeyCredentialCreationOptions]{}

// BeginRegistrationRequest represents the request body for beginning the registration process,
// the client should send a JSON object with the user's email address and display name,
// or, when WithRegistrant is used, whatever the RegistrantFunc requires, eg. a
// sign-up token in Ticket.
type BeginRegistrationRequest struct {
	Email       string `json:"email,omitempty"`
	DisplayName string `json:"display_name,omitempty"`
	Ticket      string `json:"ticket,omitempty"`
}

// BeginRegistration starts the registration process for a user.
// It expects a request with a JSON body containing the user's email address.
func (h *Handler) BeginRegistration(rw http.ResponseWriter, r *http.Request) {
	var req BeginRegistrationRequest
	ctx := r.Context()
	logger := h.opts.logger.With("method", "BeginRegistration")

	if err := BeginRegistrationEndpoint.ParseRequest(rw, r, &req); err != nil {
		logger.Error("failed to parse request", "err", err.Error())
		jsonapi.WriteErrorMsg(rw, "failed to parse request", http.StatusBadRequest)
		return
	}

	reg, ok := h.registrant(rw, r, logger, req)
	if !ok {
		return
	}

	uid, err := h.opts.newUserID(ctx)
	if err != nil {
		logger.Error("failed to allocate user ID", "err", err.Error())
		jsonapi.WriteErrorMsg(rw, "failed to create user", http.StatusInternalServerError)
		return
	}
	user, err := NewUser(uid, reg.Email, reg.DisplayName)
	if err != nil {
		logger.Error("failed to create user", "err", err.Error())
		jsonapi.WriteErrorMsg(rw, "failed to create user", http.StatusInternalServerError)
		return
	}

	creds, session, err := h.w.BeginMediatedRegistration(
		user, h.opts.mediationRequirement, h.opts.registrationOptions...)
	if err != nil {
		logger.Error("failed to begin mediated registration", "err", err.Error())
		jsonapi.WriteErrorMsg(rw, "failed to begin mediated registration", http.StatusInternalServerError)
		return
	}

	tmpKey, err := h.sm.Registering(ctx, PendingRegistration{User: user, Ticket: reg.Ticket, Session: session})
	if err != nil {
		logger.Error("failed to begin registration", "err", err.Error())
		jsonapi.WriteErrorMsg(rw, "failed to begin registration", http.StatusInternalServerError)
		return
	}

	if err := RegistrationCookie.SetChecked(rw, h.opts.sessionCookie.Cookie(tmpKey)); err != nil {
		logger.Error("failed to set registration cookie", "error", err.Error())
		jsonapi.WriteErrorMsg(rw, "failed to set registration cookie", http.StatusInternalServerError)
		return
	}
	if err := BeginRegistrationEndpoint.WriteResponse(rw, &creds.Response); err != nil {
		logger.Error("failed to write response", "error", err.Error())
		return
	}
	logger.Info("registration started", "user_id", user.ID().String(), "webauthn_name", user.WebAuthnName())
}

// registrant determines who is registering and validates their email
// address, writing an error response and returning false on failure.
func (h *Handler) registrant(rw http.ResponseWriter, r *http.Request, logger *slog.Logger, req BeginRegistrationRequest) (Registrant, bool) {
	ctx := r.Context()
	reg := Registrant{Email: req.Email, DisplayName: req.DisplayName}
	if h.opts.registrant != nil {
		var err error
		if reg, err = h.opts.registrant(ctx, r, req); err != nil {
			writeRegistrationError(rw, logger, "registrant not allowed", err)
			return Registrant{}, false
		}
	}
	if h.opts.emailValidator == nil {
		return reg, true
	}
	if err := h.opts.emailValidator.Validate(ctx, reg.Email); err != nil {
		if errors.Is(err, ErrAlreadyRegistered) {
			logger.Info("email address already registered", "email", reg.Email)
			jsonapi.WriteErrorMsg(rw, "already registered", http.StatusConflict)
			return Registrant{}, false
		}
		logger.Error("invalid email address", "email", reg.Email, "err", err.Error())
		jsonapi.WriteErrorMsg(rw, "invalid email address", http.StatusBadRequest)
		return Registrant{}, false
	}
	return reg, true
}

// writeRegistrationError reports an error from a RegistrantFunc or
// RegistrationStore.
func writeRegistrationError(rw http.ResponseWriter, logger *slog.Logger, msg string, err error) {
	switch {
	case errors.Is(err, ErrRegistrationRefused):
		logger.Info(msg, "error", err.Error())
		jsonapi.WriteErrorMsg(rw, "registration refused", http.StatusForbidden)
	case errors.Is(err, ErrAlreadyRegistered):
		logger.Info(msg, "error", err.Error())
		jsonapi.WriteErrorMsg(rw, "already registered", http.StatusConflict)
	default:
		logger.Error(msg, "error", err.Error())
		jsonapi.WriteErrorMsg(rw, "failed to register", http.StatusInternalServerError)
	}
}

// store stores a newly registered user, using RegistrationStore if the
// UserDatabase implements it.
func (h *Handler) store(ctx context.Context, reg PendingRegistration) error {
	if rs, ok := h.um.(RegistrationStore); ok {
		return rs.StoreRegistered(ctx, reg.User, reg.Ticket)
	}
	return h.um.Store(ctx, reg.User)
}

// FinishRegistrationEndpoint represents the endpoint for finishing the registration process.
// It expects a request with a JSON body containing the verification data as expected
// by the webauthn.FinishRegistration method, this method parses the request directly
// and hence the ParseRequest is not used. The response on success is simply
// a http.StatusOK with an empty body. Strictly speaking this variable is not used
// but serves to document the endpoint.
var FinishRegistrationEndpoint = jsonapi.Endpoint[struct{}, struct{}]{}

func webauthError(err error) slog.Attr {
	var werr *protocol.Error
	if errors.As(err, &werr) {
		return slog.Group("webauthn_error", "type", werr.Type, "details", werr.Details, "dev_info", werr.DevInfo, "err", werr.Err)
	}
	return slog.Attr{}
}

// FinishRegistration completes the registration begun by BeginRegistration,
// storing the user with their new credential, using
// RegistrationStore.StoreRegistered if the UserDatabase implements it, and,
// if WithLoginOnRegistration is set, logging them in.
func (h *Handler) FinishRegistration(rw http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	logger := h.opts.logger.With("method", "FinishRegistration")

	sessionKey, ok := RegistrationCookie.ReadAndClear(rw, r)
	if !ok {
		logger.Error("missing registration cookie")
		jsonapi.WriteErrorMsg(rw, "missing registration cookie", http.StatusBadRequest)
		return
	}

	reg, err := h.sm.Registered(ctx, sessionKey)
	if err != nil {
		writeSessionError(rw, logger, err)
		return
	}

	user, sessionData := reg.User, reg.Session
	if user == nil || sessionData == nil {
		logger.Error("invalid session data")
		jsonapi.WriteErrorMsg(rw, "invalid session data", http.StatusBadRequest)
		return
	}
	cred, err := h.w.FinishRegistration(user, *sessionData, r)
	if err != nil {
		logger.Error("failed to finish registration", "error", err.Error(), webauthError(err))
		jsonapi.WriteErrorMsg(rw, "failed to finish registration", http.StatusBadRequest)
		return
	}

	user.AddCredential(*cred)

	if err := h.store(ctx, reg); err != nil {
		writeRegistrationError(rw, logger, "failed to store user", err)
		return
	}

	if h.opts.loginOnRegistration {
		if err := h.lm.UserAuthenticated(r, rw, user.ID()); err != nil {
			// The user is registered, and can log in with their passkey.
			logger.Error("failed to log in registered user", "user_id", user.ID().String(), "error", err.Error())
			jsonapi.WriteErrorMsg(rw, "registered, but failed to log in", http.StatusInternalServerError)
			return
		}
	}

	logger.Info("registration successful", "user_id", user.ID(), "webauthn_name", user.WebAuthnName())
}

// BeginDiscoverableAuthenticationEndpoint represents the endpoint for beginning
// the authentication using a discoverable passkey. The user's identity will be
// determined by the user handle provided in the request. The response will contain
// the options for the authentication request.
var BeginDiscoverableAuthenticationEndpoint = jsonapi.Endpoint[struct{}, *protocol.CredentialAssertion]{}

func (h *Handler) BeginDiscoverableAuthentication(rw http.ResponseWriter, r *http.Request) {
	logger := h.opts.logger.With("method", "BeginDiscoverableAuthentication")

	options, session, err := h.w.BeginDiscoverableMediatedLogin(protocol.MediationDefault)
	if err != nil {
		logger.Error("failed to begin discoverable authentication", "error", err.Error())
		jsonapi.WriteErrorMsg(rw, "failed to begin discoverable authentication", http.StatusInternalServerError)
		return
	}
	tmpKey, err := h.sm.Authenticating(r.Context(), session)
	if err != nil {
		logger.Error("failed to begin authenticating", "error", err.Error())
		jsonapi.WriteErrorMsg(rw, "failed to begin authenticating", http.StatusInternalServerError)
		return
	}
	if err := AuthenticationCookie.SetChecked(rw, h.opts.sessionCookie.Cookie(tmpKey)); err != nil {
		logger.Error("failed to set authentication cookie", "error", err.Error())
		jsonapi.WriteErrorMsg(rw, "failed to set authentication cookie", http.StatusInternalServerError)
		return
	}

	if err := BeginDiscoverableAuthenticationEndpoint.WriteResponse(rw, options); err != nil {
		logger.Error("failed to write response", "error", err.Error())
		return
	}
	logger.Info("discoverable authentication started")
}

// FinishAuthenticationEndpoint represents the endpoint for finishing the authentication process.
// It expects a request with a JSON body containing the verification data as expected
// by the webauthn.FinishDiscoverableLogin method, this method parses the request directly
// and hence the ParseRequest is not used. The response on success is simply
// a http.StatusOK with an empty body. Strictly speaking this variable is not used
// but serves to document the endpoint.
var FinishAuthenticationEndpoint = jsonapi.Endpoint[struct{}, struct{}]{}

// FinishAuthentication completes the authentication begun by
// BeginDiscoverableAuthentication, logging the user in with the
// LoginManager. A passkey that cannot be verified, or that belongs to no
// known user, is reported as http.StatusUnauthorized.
func (h *Handler) FinishAuthentication(rw http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	logger := h.opts.logger.With("method", "FinishAuthentication")

	sessionKey, ok := AuthenticationCookie.ReadAndClear(rw, r)
	if !ok {
		logger.Error("missing authentication cookie")
		jsonapi.WriteErrorMsg(rw, "missing authentication cookie", http.StatusBadRequest)
		return
	}

	session, err := h.sm.Authenticated(ctx, sessionKey)
	if err != nil {
		writeSessionError(rw, logger, err)
		return
	}
	if session == nil {
		logger.Error("invalid session data")
		jsonapi.WriteErrorMsg(rw, "invalid session data", http.StatusBadRequest)
		return
	}

	var lookupErr error
	handler := func(_, userHandle []byte) (webauthn.User, error) {
		uid, err := NewUserID(userHandle)
		if err != nil {
			return nil, fmt.Errorf("invalid user handle: %w", err)
		}
		user, err := h.um.Lookup(ctx, uid)
		if err != nil {
			if !errors.Is(err, ErrUserNotFound) {
				lookupErr = err
			}
			return nil, fmt.Errorf("failed to lookup user %s: %w", uid.String(), err)
		}
		return user, nil
	}
	user, cred, err := h.w.FinishPasskeyLogin(handler, *session, r)
	if err != nil {
		logger.Error("failed to finish discoverable login", "error", err.Error(), webauthError(err))
		if lookupErr != nil {
			jsonapi.WriteErrorMsg(rw, "failed to lookup user", http.StatusInternalServerError)
			return
		}
		jsonapi.WriteErrorMsg(rw, "authentication failed", http.StatusUnauthorized)
		return
	}

	pu, ok := user.(*User)
	if !ok {
		logger.Error("user is not of type *User", "user_type", fmt.Sprintf("%T", user))
		jsonapi.WriteErrorMsg(rw, "internal server error", http.StatusInternalServerError)
		return
	}
	if !pu.UpdateCredential(*cred) {
		logger.Error("failed to update credential for user", "user_id", pu.ID().String(), "credential_id", base64.RawURLEncoding.EncodeToString(cred.ID))
		jsonapi.WriteErrorMsg(rw, "failed to update credential", http.StatusInternalServerError)
		return
	}

	if err := h.um.Store(ctx, pu); err != nil {
		logger.Error("failed to store user", "user_id", pu.ID().String(), "error", err.Error())
		jsonapi.WriteErrorMsg(rw, "failed to store user", http.StatusInternalServerError)
		return
	}

	if err := h.lm.UserAuthenticated(r, rw, pu.ID()); err != nil {
		logger.Error("failed to set authenticated session", "error", err.Error())
		jsonapi.WriteErrorMsg(rw, "failed to set authenticated session", http.StatusInternalServerError)
		return
	}

	logger.Info("authentication/login successful", "user_id", pu.ID(), "webauthn_name", user.WebAuthnName())
}

// VerifyAuthenticationEndpoint represents the endpoint for verifying the authentication
// of a user. It expects the user to be authenticated and to have an entry in the user database.
var VerifyAuthenticationEndpoint = jsonapi.Endpoint[struct{}, struct{}]{}

func (h *Handler) VerifyAuthentication(rw http.ResponseWriter, r *http.Request) {
	logger := h.opts.logger.With("method", "VerifyAuthentication")
	uid, err := h.lm.AuthenticateUser(r)
	if err != nil {
		logger.Error("failed to authenticate user", "error", err.Error())
		jsonapi.WriteErrorMsg(rw, "failed to authenticate user", http.StatusUnauthorized)
		return
	}
	user, err := h.um.Lookup(r.Context(), uid)
	if errors.Is(err, ErrUserNotFound) {
		logger.Info("authenticated user no longer exists", "user_id", uid.String())
		jsonapi.WriteErrorMsg(rw, "failed to authenticate user", http.StatusUnauthorized)
		return
	}
	if err != nil {
		logger.Error("failed to lookup user", "user_id", uid.String(), "error", err.Error())
		jsonapi.WriteErrorMsg(rw, "failed to lookup user", http.StatusInternalServerError)
		return
	}
	logger.Info("user authenticated", "user_id", uid.String(), "webauthn_name", user.WebAuthnName())
}

// writeSessionError reports a failure to retrieve a ceremony's state: one
// that does not exist, has expired or was already used is the client's
// problem, anything else the server's. The session key is never logged,
// since until it expires it can be used to finish the ceremony.
func writeSessionError(rw http.ResponseWriter, logger *slog.Logger, err error) {
	if errors.Is(err, ErrSessionNotFound) {
		logger.Info("session not found or expired")
		jsonapi.WriteErrorMsg(rw, "session not found or expired", http.StatusBadRequest)
		return
	}
	logger.Error("failed to retrieve session data", "error", err.Error())
	jsonapi.WriteErrorMsg(rw, "failed to retrieve session data", http.StatusInternalServerError)
}
