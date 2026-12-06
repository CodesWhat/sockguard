package proxy

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestIsStreamingRequest(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		method string
		target string
		want   bool
	}{
		{"events", http.MethodGet, "/events", true},
		{"events versioned", http.MethodGet, "/v1.45/events", true},
		{"libpod events", http.MethodGet, "/libpod/events", true},
		{"logs follow", http.MethodGet, "/containers/abc/logs?follow=1", true},
		{"logs follow versioned", http.MethodGet, "/v1.45/containers/abc/logs?follow=true", true},
		{"libpod logs follow", http.MethodGet, "/libpod/containers/abc/logs?follow=true", true},
		{"logs without follow", http.MethodGet, "/containers/abc/logs", false},
		{"logs follow false", http.MethodGet, "/containers/abc/logs?follow=0", false},
		{"stats default streams", http.MethodGet, "/containers/abc/stats", true},
		{"stats stream true", http.MethodGet, "/containers/abc/stats?stream=1", true},
		{"stats one-shot", http.MethodGet, "/containers/abc/stats?stream=0", false},
		{"service logs follow", http.MethodGet, "/services/abc/logs?follow=1", true},
		{"service logs no follow", http.MethodGet, "/services/abc/logs", false},
		{"task logs follow", http.MethodGet, "/tasks/abc/logs?follow=true", true},
		{"libpod container top stream", http.MethodGet, "/libpod/containers/abc/top?stream=true", true},
		{"libpod pod top stream", http.MethodGet, "/libpod/pods/abc/top?stream=true", true},
		{"libpod top one-shot", http.MethodGet, "/libpod/containers/abc/top", false},
		{"docker top stream ignored", http.MethodGet, "/containers/abc/top?stream=true", false},
		{"slash-bearing alias logs follow", http.MethodGet, "/containers/link/abc/logs?follow=1", true},
		{"slash-bearing alias logs no follow", http.MethodGet, "/containers/link/abc/logs", false},
		{"slash-bearing alias stats default streams", http.MethodGet, "/v1.45/containers/link/abc/stats", true},
		{"slash-bearing alias stats one-shot", http.MethodGet, "/containers/link/abc/stats?stream=0", false},
		{"slash-bearing alias wait", http.MethodPost, "/containers/link/abc/wait", true},
		{"slash-bearing alias attach ws", http.MethodGet, "/containers/link/abc/attach/ws", true},
		{"empty name logs", http.MethodGet, "/containers//logs?follow=1", false},
		{"wait", http.MethodPost, "/containers/abc/wait", true},
		{"libpod wait", http.MethodPost, "/libpod/containers/abc/wait", true},
		{"attach", http.MethodPost, "/containers/abc/attach", true},
		{"libpod attach", http.MethodPost, "/libpod/containers/abc/attach", true},
		{"attach ws", http.MethodGet, "/containers/abc/attach/ws", true},
		{"exec start", http.MethodPost, "/exec/abc/start", true},
		{"libpod exec start", http.MethodPost, "/libpod/exec/abc/start", true},
		{"exec create", http.MethodPost, "/containers/abc/exec", false},
		{"build", http.MethodPost, "/build", false},
		{"prune", http.MethodPost, "/containers/prune", false},
		{"system prune", http.MethodPost, "/system/prune", false},
		{"image pull", http.MethodPost, "/images/create?fromImage=alpine", false},
		{"image push", http.MethodPost, "/images/alpine/push", false},
		{"image load", http.MethodPost, "/images/load", false},
		{"image export", http.MethodGet, "/images/alpine/get", false},
		{"container export", http.MethodGet, "/containers/abc/export", false},
		{"container archive", http.MethodGet, "/containers/abc/archive?path=/x", false},
		{"plugin pull", http.MethodPost, "/plugins/pull", false},
		{"stop is not a stream", http.MethodPost, "/containers/abc/stop", false},
		{"system df", http.MethodGet, "/system/df", false},
		{"container list", http.MethodGet, "/containers/json", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(tc.method, tc.target, nil)
			if got := IsStreamingRequest(httptest.NewRecorder(), req); got != tc.want {
				t.Fatalf("IsStreamingRequest(%s %s) = %v, want %v", tc.method, tc.target, got, tc.want)
			}
		})
	}
	if IsStreamingRequest(httptest.NewRecorder(), nil) {
		t.Fatal("nil request must not be a stream")
	}
}

func TestIsStreamingRequestForFlavorPodman(t *testing.T) {
	t.Parallel()
	for target, want := range map[string]bool{
		"/containers/abc/top?stream=true":  true,
		"/containers/abc/top?stream=false": false,
		"/containers/abc/top":              false,
	} {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		if got := IsStreamingRequestForFlavor(httptest.NewRecorder(), req, true); got != want {
			t.Errorf("IsStreamingRequestForFlavor(podman, %s) = %v, want %v", target, got, want)
		}
	}
}

func TestApprovalAndRateLimitStreamingClassification(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		target                         string
		docker, podman, podmanApproval bool
	}{
		{"/containers/abc/logs?follow=false&follow=true", false, false, true},
		{"/containers/abc/logs?follow=true&follow=false", true, false, true},
		{"/containers/abc/logs?follow=1&Follow=0", true, false, true},
		{"/containers/abc/logs?follow=false", false, false, false},
		{"/containers/abc/logs?follow=1", true, true, true},
		{"/containers/abc/stats?stream=false&stream=true", false, false, true},
		{"/containers/abc/stats?stream=true&Stream=false", true, false, true},
		{"/containers/abc/stats?stream=false", false, false, false},
		{"/containers/abc/stats", true, true, true},
		{"/libpod/containers/abc/stats?stream=", false, false, true},
		{"/libpod/containers/abc/stats?stream=false", false, false, false},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.target, nil)
		if got := IsStreamingRequestForFlavor(httptest.NewRecorder(), req, false); got != tc.docker {
			t.Errorf("docker concurrency: %s = %v, want %v", tc.target, got, tc.docker)
		}
		if got := IsStreamingRequestForFlavor(httptest.NewRecorder(), req, true); got != tc.podman {
			t.Errorf("podman concurrency: %s = %v, want %v", tc.target, got, tc.podman)
		}
		if got := MayStreamForApproval(httptest.NewRecorder(), req, true); got != tc.podmanApproval {
			t.Errorf("podman approval: %s = %v, want %v", tc.target, got, tc.podmanApproval)
		}
	}
}

// Every genuine open-ended stream the deadline classifier exempts must also be
// a stream for the concurrency caps. Finite heavy transfers are excluded on
// purpose (see IsStreamingRequest).
func TestIsStreamingRequestParityWithLongLived(t *testing.T) {
	t.Parallel()
	for _, podman := range []bool{false, true} {
		for _, target := range []string{
			"/events",
			"/libpod/events",
			"/containers/abc/logs?follow=1",
			"/services/abc/logs?follow=1",
			"/tasks/abc/logs?follow=1",
			"/containers/abc/stats",
			"/containers/abc/top?stream=true",
			"/libpod/containers/abc/top?stream=true",
			"/libpod/pods/abc/top?stream=true",
			"/containers/abc/attach/ws",
			"/containers/link/abc/logs?follow=1",
			"/containers/link/abc/stats",
		} {
			req := httptest.NewRequest(http.MethodGet, target, nil)
			if !longLivedClassification(httptest.NewRecorder(), req, podman) {
				continue
			}
			if !IsStreamingRequestForFlavor(httptest.NewRecorder(), req, podman) {
				t.Errorf("podman=%v %s is long-lived but not a stream", podman, target)
			}
		}
	}
}
