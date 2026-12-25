/*
Copyright 2026.
Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
*/

package rbac

import (
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/util/validation"
)

// FuzzBindingNames checks the generated RoleBinding and ClusterRoleBinding
// names for any User name the apiserver accepts (a DNS-1123 subdomain) and any
// role reference: the result is a valid DNS-1123 subdomain within the
// 253-char object-name budget, ends in the kind suffix, and is deterministic.
//
//	go test -run='^$' -fuzz='^FuzzBindingNames$' -fuzztime=60s ./internal/controller/rbac
func FuzzBindingNames(f *testing.F) {
	for _, s := range []struct{ username, namespace, roleKind, refName string }{
		{"alice", "dev", "Role", "view"},
		{"alice", "dev", "ClusterRole", "system:basic-user"},
		{"alice", "dev", "ClusterRole", "system:controller:node-controller"},
		{"alice", "dev", "Role", "my_role"},
		{"alice", "dev", "Role", "team.reader"},
		{"alice", "dev", "Role", "Admin"},
		{"alice", "dev", "Role", "a::b"},
		{"alice.smith", "kube-system", "Role", ":"},
		{"a", "", "", ""},
		{"0", "x", "ClusterRole", "-"},
		{strings.Repeat("u", 253), "dev", "Role", "view"},
		{"alice", "dev", "Role", strings.Repeat("r", 253)},
		{strings.Repeat("u", 253), "dev", "ClusterRole", strings.Repeat("R:", 200)},
		{"alice", "dev", "Role", "ünïcödé\x00\n"},
	} {
		f.Add(s.username, s.namespace, s.roleKind, s.refName)
	}

	f.Fuzz(func(t *testing.T, username, namespace, roleKind, refName string) {
		// metadata.name of a User is a DNS-1123 subdomain; the apiserver
		// never hands the controller anything else.
		if len(validation.IsDNS1123Subdomain(username)) > 0 {
			t.Skip()
		}

		for _, c := range []struct {
			label, got, again, suffix string
		}{
			{
				label:  "roleBindingName",
				got:    roleBindingName(username, namespace, roleKind, refName),
				again:  roleBindingName(username, namespace, roleKind, refName),
				suffix: "-rb",
			},
			{
				label:  "clusterRoleBindingName",
				got:    clusterRoleBindingName(username, refName),
				again:  clusterRoleBindingName(username, refName),
				suffix: "-crb",
			},
		} {
			if errs := validation.IsDNS1123Subdomain(c.got); len(errs) > 0 {
				t.Fatalf("%s(%q, %q) = %q is not a valid object name: %v", c.label, username, refName, c.got, errs)
			}
			if len(c.got) > maxObjectNameLen {
				t.Fatalf("%s(%q, %q) is %d chars, over the %d budget", c.label, username, refName, len(c.got), maxObjectNameLen)
			}
			if !strings.HasSuffix(c.got, c.suffix) {
				t.Fatalf("%s(%q, %q) = %q lacks the %q suffix", c.label, username, refName, c.got, c.suffix)
			}
			if c.got != c.again {
				t.Fatalf("%s is not deterministic: %q vs %q", c.label, c.got, c.again)
			}
		}
	})
}
