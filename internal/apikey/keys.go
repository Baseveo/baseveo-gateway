// Package apikey recognises the project API keys clients present in the apikey header.
package apikey

import "crypto/subtle"

// Roles granted by API keys. Downstream services map them to Postgres roles.
const (
	// RoleAnon is for public clients such as browsers and mobile apps; row-level security applies.
	RoleAnon = "anon"
	// RoleServiceRole is for trusted servers only; it bypasses row-level security downstream.
	RoleServiceRole = "service_role"
)

// Keys holds the project's API keys.
type Keys struct {
	anon        []byte
	serviceRole []byte
}

// NewKeys returns the key set. Both keys must be long random strings and differ from each other.
func NewKeys(anon, serviceRole string) Keys {
	return Keys{anon: []byte(anon), serviceRole: []byte(serviceRole)}
}

// Identify returns the role granted by presented, or false when it is not a project key.
func (keys Keys) Identify(presented string) (string, bool) {
	candidate := []byte(presented)
	// Both comparisons always run, so response time does not reveal which key was close.
	matchesAnon := subtle.ConstantTimeCompare(candidate, keys.anon) == 1
	matchesServiceRole := subtle.ConstantTimeCompare(candidate, keys.serviceRole) == 1

	switch {
	case matchesServiceRole:
		return RoleServiceRole, true
	case matchesAnon:
		return RoleAnon, true
	default:
		return "", false
	}
}
