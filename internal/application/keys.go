// Package application recognizes the servers of server-rendered applications, which act for the
// users of their pages, by the key each of them holds, and the CI that deploys edge functions.
package application

import (
	"crypto/sha256"
	"crypto/subtle"
)

// Key lets the server that holds Value act as the application Name. An application can have
// several, so that one is replaced without an interruption.
type Key struct {
	Name  string
	Value string
}

// Keys recognizes the keys of every application.
type Keys struct {
	entries []entry
}

type entry struct {
	name string
	hash [sha256.Size]byte
}

// NewKeys returns the key set. Without any key, no application is recognized.
func NewKeys(keys []Key) Keys {
	entries := make([]entry, 0, len(keys))
	for _, key := range keys {
		entries = append(entries, entry{name: key.Name, hash: sha256.Sum256([]byte(key.Value))})
	}
	return Keys{entries: entries}
}

// Identify returns the name of the application whose key is presented, or false for any other
// value. Hashes have one length and every one is compared, so the time it takes says neither
// which key was close nor how long the keys are.
func (keys Keys) Identify(presented string) (string, bool) {
	hash := sha256.Sum256([]byte(presented))
	name, found := "", false
	for _, entry := range keys.entries {
		if subtle.ConstantTimeCompare(hash[:], entry.hash[:]) == 1 {
			name, found = entry.name, true
		}
	}
	return name, found
}
