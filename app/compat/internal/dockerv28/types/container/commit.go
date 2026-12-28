package container

import "github.com/codeswhat/sockguard/v3/app/compat/internal/dockerv28/types/common"

// CommitResponse response for the commit API call, containing the ID of the
// image that was produced.
type CommitResponse = common.IDResponse
