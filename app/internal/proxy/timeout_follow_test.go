package proxy

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestLongLivedFollowParsingPerRouteFamily pins which query-parsing rules decide
// the streaming exemption: Podman's gorilla/schema rules on libpod routes and
// Docker's httputils.BoolValue rules on compat routes.
func TestLongLivedFollowParsingPerRouteFamily(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		target string
		want   bool
	}{
		// libpod logs: case-insensitive key, last repeated value, ParseBool.
		{"libpod logs follow true", "/libpod/containers/abc/logs?follow=true", true},
		{"libpod logs follow 1", "/libpod/containers/abc/logs?follow=1", true},
		{"libpod logs follow TRUE", "/libpod/containers/abc/logs?follow=TRUE", true},
		{"libpod logs follow 0", "/libpod/containers/abc/logs?follow=0", false},
		{"libpod logs follow false", "/libpod/containers/abc/logs?follow=false", false},
		{"libpod logs follow garbage", "/libpod/containers/abc/logs?follow=garbage", false},
		{"libpod logs follow yes is not a bool", "/libpod/containers/abc/logs?follow=yes", false},
		{"libpod logs follow absent", "/libpod/containers/abc/logs", false},
		{"libpod logs false then true", "/libpod/containers/abc/logs?follow=false&follow=true", true},
		{"libpod logs true then false", "/libpod/containers/abc/logs?follow=true&follow=false", false},
		{"libpod logs capitalised key", "/libpod/containers/abc/logs?Follow=true", true},
		{"libpod logs upper key", "/v5.0.0/libpod/containers/abc/logs?FOLLOW=1", true},
		{"libpod logs capitalised key false", "/libpod/containers/abc/logs?Follow=false", false},
		// libpod stats: stream defaults true.
		{"libpod stats default", "/libpod/containers/abc/stats", true},
		{"libpod stats stream false", "/libpod/containers/abc/stats?stream=false", false},
		{"libpod stats stream 0", "/libpod/containers/abc/stats?stream=0", false},
		{"libpod stats capitalised key false", "/libpod/containers/abc/stats?Stream=false", false},
		{"libpod stats true then false", "/libpod/containers/abc/stats?stream=true&stream=false", false},
		{"libpod stats false then true", "/libpod/containers/abc/stats?stream=false&stream=true", true},
		{"libpod stats garbage", "/libpod/containers/abc/stats?stream=garbage", false},
		{"libpod stats TRUE", "/libpod/containers/abc/stats?stream=TRUE", true},
		// Docker compat: first exact-case value, falsy set 0/no/false/none/empty.
		{"compat logs follow true", "/containers/abc/logs?follow=true", true},
		{"compat logs follow 1", "/containers/abc/logs?follow=1", true},
		{"compat logs follow TRUE", "/containers/abc/logs?follow=TRUE", true},
		{"compat logs follow 0", "/containers/abc/logs?follow=0", false},
		{"compat logs follow false", "/containers/abc/logs?follow=false", false},
		{"compat logs follow garbage", "/containers/abc/logs?follow=garbage", true},
		{"compat logs false then true uses first", "/containers/abc/logs?follow=false&follow=true", false},
		{"compat logs true then false uses first", "/containers/abc/logs?follow=true&follow=false", true},
		{"compat logs capitalised key is ignored", "/containers/abc/logs?Follow=true", false},
		{"compat stats default", "/containers/abc/stats", true},
		{"compat stats stream false", "/containers/abc/stats?stream=false", false},
		{"compat stats capitalised key keeps default", "/containers/abc/stats?Stream=false", true},
		{"compat stats false then true uses first", "/containers/abc/stats?stream=false&stream=true", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(http.MethodGet, tc.target, nil)
			if got := longLivedClassification(httptest.NewRecorder(), req, false); got != tc.want {
				t.Fatalf("longLivedClassification(GET %s) = %v, want %v", tc.target, got, tc.want)
			}
		})
	}
}
