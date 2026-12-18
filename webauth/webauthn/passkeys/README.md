# Package [cloudeng.io/webapp/webauth/webauthn/passkeys](https://pkg.go.dev/cloudeng.io/webapp/webauth/webauthn/passkeys?tab=doc)

```go
import cloudeng.io/webapp/webauth/webauthn/passkeys
```

Package passkeys provides support for creating and authenticating WebAuthn
passkeys.

## Constants
### AuthenticationCookie, RegistrationCookie
```go
const (
	// AuthenticationCookie is set during the login/authentication
	// webauthn flow (set in Begin and cleared in Finish).
	AuthenticationCookie = cookies.Secure("webauthn_authentication")
	// RegistrationCookie is set during the registration webauthn flow
	// (set in Begin and cleared in Finish).
	RegistrationCookie = cookies.Secure("webauthn_registration")
)
```

### DefaultSessionPrefix
```go
const DefaultSessionPrefix = "passkeys/sessions"
```
DefaultSessionPrefix is the key prefix used when WithSessionPrefix is not
supplied.

### DefaultSessionTTL
```go
const DefaultSessionTTL = 5 * time.Minute
```
DefaultSessionTTL is how long a ceremony's state is kept when WithSessionTTL
is not supplied.

### MaxUserIDLength
```go
const MaxUserIDLength = 64
```
MaxUserIDLength is the maximum length, in bytes, of a UserID, which is the
limit WebAuthn places on a user handle.



## Variables
### BeginDiscoverableAuthenticationEndpoint
```go
BeginDiscoverableAuthenticationEndpoint = jsonapi.Endpoint[struct{}, *protocol.CredentialAssertion]{}

```
BeginDiscoverableAuthenticationEndpoint represents the endpoint for
beginning the authentication using a discoverable passkey. The user's
identity will be determined by the user handle provided in the request.
The response will contain the options for the authentication request.

### BeginRegistrationEndpoint
```go
BeginRegistrationEndpoint = jsonapi.Endpoint[
	BeginRegistrationRequest,
	*protocol.PublicKeyCredentialCreationOptions]{}

```
BeginRegistrationEndpoint represents the endpoint for beginning the
registration process.

### ErrAlreadyRegistered
```go
ErrAlreadyRegistered = errors.New("passkeys: already registered")

```
ErrAlreadyRegistered may be returned, possibly wrapped, by an EmailValidator
to refuse an email address that is already registered, which the Handler
reports as a conflict rather than as a bad request.

### ErrRegistrationRefused
```go
ErrRegistrationRefused = errors.New("passkeys: registration refused")

```
ErrRegistrationRefused may be returned, possibly wrapped, by a
RegistrantFunc or RegistrationStore.StoreRegistered to refuse a registration
that the application does not allow, eg. one whose sign-up has expired or
was already used. The Handler reports it as http.StatusForbidden.

### ErrSessionNotFound
```go
ErrSessionNotFound = errors.New("passkeys: session not found or expired")

```
ErrSessionNotFound is returned, possibly wrapped, by the SessionManager
methods that end a ceremony when the session does not exist, has expired or
has already been used. The Handler treats it as a bad request rather than as
an internal error.

### ErrUserNotFound
```go
ErrUserNotFound = errors.New("passkeys: user not found")

```
ErrUserNotFound is returned, possibly wrapped, by UserDatabase.Lookup for a
user that does not exist. The Handler treats it as a failure to authenticate
rather than as an internal error.

### FinishAuthenticationEndpoint
```go
FinishAuthenticationEndpoint = jsonapi.Endpoint[struct{}, struct{}]{}

```
FinishAuthenticationEndpoint represents the endpoint for finishing the
authentication process. It expects a request with a JSON body containing
the verification data as expected by the webauthn.FinishDiscoverableLogin
method, this method parses the request directly and hence the ParseRequest
is not used. The response on success is simply a http.StatusOK with an empty
body. Strictly speaking this variable is not used but serves to document the
endpoint.

### FinishRegistrationEndpoint
```go
FinishRegistrationEndpoint = jsonapi.Endpoint[struct{}, struct{}]{}

```
FinishRegistrationEndpoint represents the endpoint for finishing the
registration process. It expects a request with a JSON body containing the
verification data as expected by the webauthn.FinishRegistration method,
this method parses the request directly and hence the ParseRequest is not
used. The response on success is simply a http.StatusOK with an empty body.
Strictly speaking this variable is not used but serves to document the
endpoint.

### VerifyAuthenticationEndpoint
```go
VerifyAuthenticationEndpoint = jsonapi.Endpoint[struct{}, struct{}]{}

```
VerifyAuthenticationEndpoint represents the endpoint for verifying the
authentication of a user. It expects the user to be authenticated and to
have an entry in the user database.



## Types
### Type BeginRegistrationRequest
```go
type BeginRegistrationRequest struct {
	Email       string `json:"email,omitempty"`
	DisplayName string `json:"display_name,omitempty"`
	Ticket      string `json:"ticket,omitempty"`
}
```
BeginRegistrationRequest represents the request body for beginning the
registration process, the client should send a JSON object with the user's
email address and display name, or, when WithRegistrant is used, whatever
the RegistrantFunc requires, eg. a sign-up token in Ticket.


### Type EmailValidator
```go
type EmailValidator interface {
	Validate(ctx context.Context, email string) error
}
```
EmailValidator defines an interface for validating the email address
supplied when a user begins to register. An error refuses the registration:
one wrapping ErrAlreadyRegistered with http.StatusConflict, any other with
http.StatusBadRequest.


### Type Handler
```go
type Handler struct {
	// contains filtered or unexported fields
}
```
Handler provides http Handlers that implement passkey registration and
authentication using the WebAuthn protocol. These endpoints accept JSON
requests and responses.

### Functions

```go
func NewHandler(w WebAuthn, sm SessionManager, um UserDatabase, lm LoginManager, opts ...HandlerOption) *Handler
```
NewHandler creates a new passkeys handler with the provided WebAuthn
implementation, session and user managers.



### Methods

```go
func (h *Handler) BeginDiscoverableAuthentication(rw http.ResponseWriter, r *http.Request)
```


```go
func (h *Handler) BeginRegistration(rw http.ResponseWriter, r *http.Request)
```
BeginRegistration starts the registration process for a user. It expects a
request with a JSON body containing the user's email address.


```go
func (h *Handler) FinishAuthentication(rw http.ResponseWriter, r *http.Request)
```
FinishAuthentication completes the authentication begun by
BeginDiscoverableAuthentication, logging the user in with the LoginManager.
A passkey that cannot be verified, or that belongs to no known user,
is reported as http.StatusUnauthorized.


```go
func (h *Handler) FinishRegistration(rw http.ResponseWriter, r *http.Request)
```
FinishRegistration completes the registration begun by
BeginRegistration, storing the user with their new credential, using
RegistrationStore.StoreRegistered if the UserDatabase implements it, and,
if WithLoginOnRegistration is set, logging them in.


```go
func (h *Handler) VerifyAuthentication(rw http.ResponseWriter, r *http.Request)
```




### Type HandlerOption
```go
type HandlerOption func(*options)
```
HandlerOption represents an option for configuring the Handler.

### Functions

```go
func WithEmailValidator(validator EmailValidator) HandlerOption
```
WithEmailValidator sets the email validator for the handler.


```go
func WithLogger(logger *slog.Logger) HandlerOption
```
WithLogger sets the logger for the handler. The default is discard log
output.


```go
func WithLoginOnRegistration(login bool) HandlerOption
```
WithLoginOnRegistration logs in a user who finishes registering, by calling
the LoginManager's UserAuthenticated, so that they are not asked to use the
passkey they have just created straight away.


```go
func WithMediation(mediation protocol.CredentialMediationRequirement) HandlerOption
```
WithMediation sets the mediation requirement for the handler.


```go
func WithNewUserID(fn func(context.Context) (UserID, error)) HandlerOption
```
WithNewUserID sets the function that chooses the ID of a user who begins to
register, eg. by allocating the primary key of their record. The default is
NewRandomUserID. See UserID for what is required of an ID.


```go
func WithRegistrant(fn RegistrantFunc) HandlerOption
```
WithRegistrant sets the function that determines who is registering,
in place of the email address and display name sent by the client. It allows
an application to require that registration follow a step of its own,
such as verifying the email address, and with RegistrationStore to complete
that step atomically with storing the new user. An EmailValidator is applied
to the email address it returns.


```go
func WithRegistrationOptions(opts ...webauthn.RegistrationOption) HandlerOption
```
WithRegistrationOptions sets the registration options for the handler.


```go
func WithSessionCookieScopeAndDuration(ck cookies.ScopeAndDuration) HandlerOption
```
WithSessionCookieScopeAndDuration sets the session cookie's scope (domain,
path) and duration.




### Type JWTCookieLoginManager
```go
type JWTCookieLoginManager struct {

	// LoginCookie is set when the user has successfully logged in using
	// webauthn and is used to inform the server that the user has
	// successfully logged in
	LoginCookie cookies.Secure // initialized as cookies.T("webauthn_login")
	// contains filtered or unexported fields
}
```
JWTCookieLoginManager implements the LoginManager interface using JWTs
stored in cookies.

### Functions

```go
func NewJWTCookieLoginManager(signer jwtutil.Signer, issuer string, cookie cookies.ScopeAndDuration) (JWTCookieLoginManager, error)
```
NewJWTCookieLoginManager creates a new JWTCookieLoginManager instance.
Since signer only signs, the Validator used to verify the tokens it issues
(see AuthenticateUser) is built here from its public key. It returns an
error if signer's signatures are too large for its JWTs to fit in a cookie,
see jwtutil.CheckCookieSigner.



### Methods

```go
func (m JWTCookieLoginManager) AuthenticateUser(r *http.Request) (UserID, error)
```


```go
func (m JWTCookieLoginManager) UserAuthenticated(r *http.Request, rw http.ResponseWriter, user UserID) error
```




### Type LoginManager
```go
type LoginManager interface {
	// UserAuthenticated is called after a user has successfully logged in with a passkey.
	// It should be used to set a session Cookie, or a JWT token to be validated
	// on subsequent requests. The expiration parameter indicates how long the
	// login session should be valid.
	UserAuthenticated(r *http.Request, rw http.ResponseWriter, user UserID) error

	// AuthenticateUser is called to validate the user based on the request.
	// It should return the UserID of the authenticated user or an error if authentication fails.
	AuthenticateUser(r *http.Request) (UserID, error)
}
```
LoginManager defines the interface for managing logged in users who have
authenticated using a passkey.


### Type PendingRegistration
```go
type PendingRegistration struct {
	// User is the user being registered.
	User *User
	// Ticket is the opaque value supplied by the application's
	// RegistrantFunc, if any, and handed to RegistrationStore.StoreRegistered.
	Ticket string
	// Session is the WebAuthn session data for the ceremony.
	Session *webauthn.SessionData
}
```
PendingRegistration is the state of a registration ceremony kept between its
'begin' and 'finish' requests.


### Type RAMUserDatabase
```go
type RAMUserDatabase struct {
	*SessionStore
	// contains filtered or unexported fields
}
```
RAMUserDatabase is an in-memory UserDatabase and SessionManager, for tests
and examples.

### Functions

```go
func NewRAMUserDatabase() *RAMUserDatabase
```
NewRAMUserDatabase returns an empty RAMUserDatabase, whose sessions are kept
by NewMemorySessionStore.



### Methods

```go
func (um RAMUserDatabase) Lookup(_ context.Context, uid UserID) (*User, error)
```


```go
func (um RAMUserDatabase) Store(_ context.Context, user *User) error
```




### Type Registrant
```go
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
```
Registrant identifies the user who is beginning to register, as determined
by the application rather than by the client, see WithRegistrant.


### Type RegistrantFunc
```go
type RegistrantFunc func(ctx context.Context, r *http.Request, req BeginRegistrationRequest) (Registrant, error)
```
RegistrantFunc determines who is registering from the request that begins a
registration and its parsed body. An error wrapping ErrRegistrationRefused
is reported as http.StatusForbidden, one wrapping ErrAlreadyRegistered as
http.StatusConflict, and any other as http.StatusInternalServerError.


### Type RegistrationStore
```go
type RegistrationStore interface {
	StoreRegistered(ctx context.Context, user *User, ticket string) error
}
```
RegistrationStore may be implemented by a UserDatabase that needs to
complete an application-defined registration, such as a sign-up whose email
address has been verified, in the same transaction as storing the newly
registered user. When the UserDatabase supplied to NewHandler implements it,
FinishRegistration calls StoreRegistered, with the ticket returned by the
RegistrantFunc (see WithRegistrant), instead of Store.

StoreRegistered should return an error wrapping ErrRegistrationRefused if
the ticket is no longer valid, eg. because it has expired or was already
used, and one wrapping ErrAlreadyRegistered if the user's email address has
been registered since the registration began. Nothing should be stored when
an error is returned.


### Type SessionManager
```go
type SessionManager interface {
	// Registering stores the state of a registration ceremony.
	Registering(ctx context.Context, reg PendingRegistration) (tmpKey string, err error)
	// Registered returns and removes the state stored by Registering.
	Registered(ctx context.Context, tmpKey string) (PendingRegistration, error)

	// Authenticating stores the state of an authentication ceremony.
	Authenticating(ctx context.Context, sessionData *webauthn.SessionData) (tmpKey string, err error)
	// Authenticated returns and removes the state stored by Authenticating.
	Authenticated(ctx context.Context, tmpKey string) (sessionData *webauthn.SessionData, err error)
}
```
SessionManager is the interface used by passkeys.Handler to keep the
state of a WebAuthn ceremony between its 'begin' and 'finish' requests.
The 'begin' methods return a key that the Handler sends to the client in a
cookie; the 'finish' methods return the state stored under that key and must
remove it, so that each ceremony can be finished at most once.


### Type SessionStore
```go
type SessionStore struct {
	// contains filtered or unexported fields
}
```
SessionStore is a SessionManager that keeps ceremony state in an
objstore.Store, with an expiry time. With a store shared between servers,
such as a database table, a ceremony begun on one server can be finished on
another.

The key sent to the client is 32 random bytes. It is not stored:
objects are stored under its SHA-256 digest, so that someone able to read
the store cannot use what they read to finish another user's ceremony.
Registration and authentication state are kept under different prefixes,
so that a key issued for one cannot be used for the other.

Expired state is never returned, but is removed only when it is next read or
by Sweep.

### Functions

```go
func NewMemorySessionStore(opts ...SessionStoreOption) *SessionStore
```
NewMemorySessionStore returns a SessionStore that keeps state in memory,
which serves a single server.


```go
func NewSessionStore(store objstore.Store, opts ...SessionStoreOption) *SessionStore
```
NewSessionStore returns a SessionStore that keeps state in store, using the
local clock for expiry.



### Methods

```go
func (s *SessionStore) Authenticated(ctx context.Context, tmpKey string) (*webauthn.SessionData, error)
```
Authenticated implements SessionManager.


```go
func (s *SessionStore) Authenticating(ctx context.Context, sessionData *webauthn.SessionData) (string, error)
```
Authenticating implements SessionManager.


```go
func (s *SessionStore) Registered(ctx context.Context, tmpKey string) (PendingRegistration, error)
```
Registered implements SessionManager.


```go
func (s *SessionStore) Registering(ctx context.Context, reg PendingRegistration) (string, error)
```
Registering implements SessionManager.


```go
func (s *SessionStore) Sweep(ctx context.Context) (int, error)
```
Sweep removes expired state, returning the number of objects removed.
It requires that the store implement objstore.Lister, and is intended to be
called periodically by one server.




### Type SessionStoreOption
```go
type SessionStoreOption func(*SessionStore)
```
SessionStoreOption represents an option to NewSessionStore.

### Functions

```go
func WithSessionPrefix(prefix string) SessionStoreOption
```
WithSessionPrefix sets the prefix of the keys used in the store, see
DefaultSessionPrefix. Leading and trailing slashes are trimmed, and an empty
prefix places objects at the root of the store.


```go
func WithSessionTTL(ttl time.Duration) SessionStoreOption
```
WithSessionTTL sets how long a ceremony's state is kept, see
DefaultSessionTTL. It should be no shorter than the timeouts configured for
webauthn.WebAuthn, which bound how long a user has to finish.




### Type User
```go
type User struct {
	// contains filtered or unexported fields
}
```
User represents a user that registers to use a passkey and implements
webauthn.User. See UserData for storing and restoring one.

### Functions

```go
func NewUser(id UserID, email, displayName string) (*User, error)
```
NewUser returns a user with no credentials.


```go
func NewUserFromData(d UserData) (*User, error)
```
NewUserFromData returns the User that d describes.



### Methods

```go
func (u *User) AddCredential(cred webauthn.Credential)
```
AddCredential adds cred to the user's credentials.


```go
func (u *User) Data() UserData
```
Data returns the persistent form of the user. The credentials are copied,
so later changes to the user do not affect it.


```go
func (u *User) DisplayName() string
```
DisplayName returns the user's display name.


```go
func (u *User) Email() string
```
Email returns the user's email address, as supplied by the user.


```go
func (u *User) ID() UserID
```
ID returns the user's ID.


```go
func (u *User) MarshalJSON() ([]byte, error)
```
MarshalJSON implements json.Marshaler, using UserData.


```go
func (u *User) UnmarshalJSON(b []byte) error
```
UnmarshalJSON implements json.Unmarshaler, using UserData.


```go
func (u *User) UpdateCredential(cred webauthn.Credential) bool
```
UpdateCredential replaces the user's credential with the same ID as cred,
reporting whether there was one.


```go
func (u *User) WebAuthnCredentials() []webauthn.Credential
```
WebAuthnCredentials implements webauthn.User.


```go
func (u *User) WebAuthnDisplayName() string
```
WebAuthnDisplayName implements webauthn.User.


```go
func (u *User) WebAuthnID() []byte
```
WebAuthnID implements webauthn.User.


```go
func (u *User) WebAuthnName() string
```
WebAuthnName implements webauthn.User.




### Type UserData
```go
type UserData struct {
	ID          UserID                `json:"id"`
	Email       string                `json:"email"`
	DisplayName string                `json:"display_name"`
	Credentials []webauthn.Credential `json:"credentials,omitempty"`
}
```
UserData is the persistent form of a User, for a UserDatabase to store and
to restore the User from with NewUserFromData. It marshals to and from JSON,
as does User itself.


### Type UserDatabase
```go
type UserDatabase interface {
	// Store persists the user, replacing any user with the same ID.
	Store(ctx context.Context, user *User) error

	// Lookup returns the user with the given ID, or an error wrapping
	// ErrUserNotFound if there is none.
	Lookup(ctx context.Context, uid UserID) (*User, error)
}
```
UserDatabase is an interface for a user database that supports registering
and authenticating passkeys. A User is stored and restored using UserData,
see User.Data and NewUserFromData.


### Type UserID
```go
type UserID struct {
	// contains filtered or unexported fields
}
```
UserID identifies a user to WebAuthn: it is the user handle that an
authenticator stores with a passkey and returns when the passkey is used,
and so is how a user is found when they log in.

It is 1 to MaxUserIDLength bytes chosen by the application, eg. the
primary key of the user's record, or random bytes from NewRandomUserID.
WebAuthn requires that it contain no personally identifying information,
such as an email address, since it is not protected by the authenticator.

The zero value is not a valid UserID, see IsZero. A UserID is comparable and
so may be used as a map key.

### Functions

```go
func NewRandomUserID() (UserID, error)
```
NewRandomUserID returns a UserID of MaxUserIDLength random bytes.


```go
func NewUserID(b []byte) (UserID, error)
```
NewUserID returns the UserID made up of b, which must be 1 to
MaxUserIDLength bytes long.


```go
func ParseUserID(s string) (UserID, error)
```
ParseUserID parses the form returned by String.



### Methods

```go
func (u UserID) Bytes() []byte
```
Bytes returns a copy of the bytes that make up the UserID.


```go
func (u UserID) IsZero() bool
```
IsZero reports whether u is the zero value, which is not a valid UserID.


```go
func (u UserID) MarshalText() ([]byte, error)
```
MarshalText implements encoding.TextMarshaler, using the form String
returns.


```go
func (u UserID) String() string
```
String returns the UserID in base64.RawURLEncoding, the form ParseUserID
accepts.


```go
func (u *UserID) UnmarshalText(text []byte) error
```
UnmarshalText implements encoding.TextUnmarshaler.




### Type WebAuthn
```go
type WebAuthn interface {
	BeginMediatedRegistration(user webauthn.User, mediation protocol.CredentialMediationRequirement, opts ...webauthn.RegistrationOption) (creation *protocol.CredentialCreation, session *webauthn.SessionData, err error)
	FinishRegistration(user webauthn.User, session webauthn.SessionData, r *http.Request) (*webauthn.Credential, error)
	BeginDiscoverableMediatedLogin(mediation protocol.CredentialMediationRequirement, opts ...webauthn.LoginOption) (*protocol.CredentialAssertion, *webauthn.SessionData, error)
	FinishPasskeyLogin(handler webauthn.DiscoverableUserHandler, session webauthn.SessionData, request *http.Request) (user webauthn.User, credential *webauthn.Credential, err error)
}
```
WebAuthn defines the subset of webauthn.WebAuthn used by this package.





