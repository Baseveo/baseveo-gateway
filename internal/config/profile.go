package config

import (
	"fmt"
	"slices"
	"strings"
)

// Service is one of the services behind the gateway.
type Service string

// The services a profile can run.
const (
	Auth     Service = "auth"
	Rest     Service = "rest"
	Realtime Service = "realtime"
	Storage  Service = "storage"
	Meta     Service = "meta"
)

// Profile names a supported set of services. Compose and the CLI start the same sets
// (baseveo-infra), so that a service is absent only because someone chose it.
type Profile string

// The supported profiles, each one adding to the one before.
const (
	ProfileAuth    Profile = "auth"
	ProfileAPI     Profile = "api"
	ProfileBackend Profile = "backend"
	ProfileFull    Profile = "full"
)

var profiles = []Profile{ProfileAuth, ProfileAPI, ProfileBackend, ProfileFull}

// Runs tells whether service is part of the profile.
func (profile Profile) Runs(service Service) bool {
	switch service {
	case Auth:
		return true
	case Rest:
		return profile != ProfileAuth
	case Realtime, Storage:
		return profile == ProfileBackend || profile == ProfileFull
	case Meta:
		return profile == ProfileFull
	default:
		return false
	}
}

func parseProfile(value string) (Profile, error) {
	if profile := Profile(value); slices.Contains(profiles, profile) {
		return profile, nil
	}
	names := make([]string, 0, len(profiles))
	for _, profile := range profiles {
		names = append(names, string(profile))
	}
	return "", fmt.Errorf("BASEVEO_PROFILE: %q is not a profile, use one of %s", value, strings.Join(names, ", "))
}
