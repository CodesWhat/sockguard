package filter

import "testing"

// remoteOptionCase is one "o" entry for a remote filesystem volume and whether
// the volume gate should accept it.
type remoteOptionCase struct {
	opt   string
	allow bool
}

func runRemoteOptionCases(t *testing.T, fsType, device string, cases []remoteOptionCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(fsType+"/"+tc.opt, func(t *testing.T) {
			options := map[string]string{"type": fsType, "device": device, "o": "addr=10.0.0.5," + tc.opt}
			if fsType == "cifs" || fsType == "smb3" {
				options["o"] = tc.opt
			}
			reason := denyLocalVolumeBindDeviceReason("local", options, nil, "volume create")
			if allowed := reason == ""; allowed != tc.allow {
				t.Fatalf("o=%q allowed = %t, want %t: %s", tc.opt, allowed, tc.allow, reason)
			}
		})
	}
}

func TestLocalVolumeNFSOptions(t *testing.T) {
	cases := []remoteOptionCase{
		// flags
		{"noresvport", true}, {"resvport", true},
		{"softreval", true}, {"nosoftreval", true},
		{"fsc", true}, {"nofsc", true},
		{"sharecache", true}, {"nosharecache", true},
		{"hard", true}, {"soft", true}, {"intr", true}, {"nointr", true},
		{"lock", true}, {"nolock", true}, {"ac", true}, {"noac", true},
		{"NORESVPORT", false}, {"noresvport=1", false}, {"fsc=cache", false},
		// proto
		{"proto=tcp", true}, {"proto=udp", true}, {"proto=tcp6", true}, {"proto=udp6", true}, {"proto=rdma", true},
		{"proto=sctp", false}, {"proto=rdma6", false}, {"proto=", false},
		{"mountproto=tcp", true}, {"mountproto=udp6", true},
		{"mountproto=rdma", false}, {"mountproto=", false},
		// numeric ranges
		{"port=2049", true}, {"port=0", true}, {"port=65535", true}, {"port=65536", false}, {"port=-1", false}, {"port=", false}, {"port=20 49", false}, {"port=0x801", false},
		{"mountport=20048", true}, {"mountport=65536", false}, {"mountport=abc", false},
		{"rsize=1048576", true}, {"rsize=1048577", false}, {"rsize=0", true}, {"rsize=-4", false},
		{"wsize=65536", true}, {"wsize=1048577", false}, {"wsize=1k", false},
		{"timeo=600", true}, {"timeo=600001", false}, {"timeo=", false},
		{"retrans=2", true}, {"retrans=65536", false}, {"retrans=+2", false},
		{"actimeo=30", true}, {"actimeo=2592001", false}, {"actimeo=99999999999", false},
		{"acregmin=3", true}, {"acregmin=2592001", false},
		{"acregmax=60", true}, {"acregmax=x", false},
		{"acdirmin=30", true}, {"acdirmin=-1", false},
		{"acdirmax=60", true}, {"acdirmax=2592001", false},
		{"nconnect=1", true}, {"nconnect=16", true}, {"nconnect=0", false}, {"nconnect=17", false},
		{"minorversion=0", true}, {"minorversion=2", true}, {"minorversion=3", false}, {"minorversion=", false},
		{"namlen=255", true}, {"namlen=256", false},
		// enumerated values
		{"lookupcache=all", true}, {"lookupcache=none", true}, {"lookupcache=pos", true}, {"lookupcache=positive", true},
		{"lookupcache=neg", false}, {"lookupcache=", false},
		{"local_lock=none", true}, {"local_lock=all", true}, {"local_lock=flock", true}, {"local_lock=posix", true},
		{"local_lock=some", false}, {"local_lock=", false},
		{"sec=sys", true}, {"sec=krb5p", true}, {"sec=krb5", true}, {"sec=lkey", false}, {"sec=ntlmssp", false},
		{"vers=4.2", true}, {"nfsvers=3", true}, {"vers=5", false}, {"nfsvers=4.3", false},
		// clientaddr is the client's own IP literal, never a name
		{"clientaddr=10.0.0.9", true}, {"clientaddr=2001:db8::9", true},
		{"clientaddr=files.example", false}, {"clientaddr=fe80::1%eth0", false}, {"clientaddr=", false}, {"clientaddr=10.0.0.9,", true},
		// still refused: credentials files, host-path reaching options, privilege semantics smuggled in
		{"credentials=/etc/nfs.creds", false}, {"passwd=/etc/shadow", false}, {"sloppy", false},
		{"context=system_u:object_r:foo_t:s0", false}, {"bind", false}, {"remount", false}, {"lowerdir=/", false},
	}
	for _, fsType := range []string{"nfs", "nfs4"} {
		runRemoteOptionCases(t, fsType, "files.example:/exports/project", cases)
	}
}

func TestLocalVolumeCIFSOptions(t *testing.T) {
	cases := []remoteOptionCase{
		// existing options stay accepted
		{"guest", true}, {"seal", true}, {"serverino", true}, {"noserverino", true}, {"noperm", true}, {"nounix", true},
		{"vers=3.1.1", true}, {"vers=3.0", true}, {"vers=default", true}, {"vers=4.0", false}, {"vers=", false},
		{"sec=ntlmssp", true}, {"sec=krb5i", true}, {"sec=ntlmv2", false},
		{"domain=WORKGROUP", true}, {"domain=bad/dom", false}, {"domain=", false},
		{"file_mode=0640", true}, {"dir_mode=0750", true}, {"file_mode=0899", false}, {"dir_mode=7", false},
		// added flags
		{"forceuid", true}, {"forcegid", true}, {"nobrl", true}, {"mfsymlinks", true},
		{"forceuid=1", false}, {"nobrl=yes", false}, {"nodfs", false},
		// numeric ranges
		{"uid=1000", true}, {"uid=0", true}, {"uid=4294967295", true}, {"uid=4294967296", false}, {"uid=-1", false}, {"uid=", false}, {"uid=root", false},
		{"gid=1000", true}, {"gid=4294967296", false}, {"gid=1 0", false},
		{"port=445", true}, {"port=65536", false}, {"port=x", false},
		{"actimeo=1", true}, {"actimeo=2592001", false}, {"actimeo=-1", false},
		{"rsize=4194304", true}, {"rsize=16777216", true}, {"rsize=16777217", false}, {"rsize=", false},
		{"wsize=65536", true}, {"wsize=16777217", false}, {"wsize=1M", false},
		// enumerated and charset values
		{"cache=none", true}, {"cache=strict", true}, {"cache=loose", true}, {"cache=all", false}, {"cache=", false},
		{"iocharset=utf8", true}, {"iocharset=iso8859-1", true}, {"iocharset=cp437", true},
		{"iocharset=", false}, {"iocharset=../../etc", false}, {"iocharset=utf 8", false},
		// still refused: credentials files and other host-path reaching or privilege options
		{"credentials=/etc/smb.creds", false}, {"cred=/etc/smb.creds", false}, {"credentials=", false},
		{"setuids", false}, {"unc=//other/share", false}, {"ip=10.0.0.1", false},
		{"addr=10.0.0.1", true},
	}
	for _, fsType := range []string{"cifs", "smb3"} {
		runRemoteOptionCases(t, fsType, "//files.example/project", cases)
	}
}
