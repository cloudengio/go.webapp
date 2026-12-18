// Copyright 2025 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package passkeys

import (
	"context"
	"errors"
	"sync"
)

// ErrUserNotFound is returned, possibly wrapped, by UserDatabase.Lookup for
// a user that does not exist. The Handler treats it as a failure to
// authenticate rather than as an internal error.
var ErrUserNotFound = errors.New("passkeys: user not found")

// UserDatabase is an interface for a user database that supports registering
// and authenticating passkeys. A User is stored and restored using UserData,
// see User.Data and NewUserFromData.
type UserDatabase interface {
	// Store persists the user, replacing any user with the same ID.
	Store(ctx context.Context, user *User) error

	// Lookup returns the user with the given ID, or an error wrapping
	// ErrUserNotFound if there is none.
	Lookup(ctx context.Context, uid UserID) (*User, error)
}

// RegistrationStore may be implemented by a UserDatabase that needs to
// complete an application-defined registration, such as a sign-up whose
// email address has been verified, in the same transaction as storing the
// newly registered user. When the UserDatabase supplied to NewHandler
// implements it, FinishRegistration calls StoreRegistered, with the ticket
// returned by the RegistrantFunc (see WithRegistrant), instead of Store.
//
// StoreRegistered should return an error wrapping ErrRegistrationRefused if
// the ticket is no longer valid, eg. because it has expired or was already
// used, and one wrapping ErrAlreadyRegistered if the user's email address
// has been registered since the registration began. Nothing should be stored
// when an error is returned.
type RegistrationStore interface {
	StoreRegistered(ctx context.Context, user *User, ticket string) error
}

// RAMUserDatabase is an in-memory UserDatabase and SessionManager, for tests
// and examples.
type RAMUserDatabase struct {
	*SessionStore
	*userDatabase
}

// NewRAMUserDatabase returns an empty RAMUserDatabase, whose sessions are
// kept by NewMemorySessionStore.
func NewRAMUserDatabase() *RAMUserDatabase {
	return &RAMUserDatabase{
		SessionStore: NewMemorySessionStore(),
		userDatabase: &userDatabase{users: map[UserID]UserData{}},
	}
}

type userDatabase struct {
	mu    sync.Mutex
	users map[UserID]UserData
}

func (um *userDatabase) Store(_ context.Context, user *User) error {
	um.mu.Lock()
	defer um.mu.Unlock()
	um.users[user.ID()] = user.Data()
	return nil
}

func (um *userDatabase) Lookup(_ context.Context, uid UserID) (*User, error) {
	um.mu.Lock()
	defer um.mu.Unlock()
	d, exists := um.users[uid]
	if !exists {
		return nil, ErrUserNotFound
	}
	return NewUserFromData(d)
}
