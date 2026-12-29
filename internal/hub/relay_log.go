package hub

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	capri "github.com/AgentsHarness/capri-hub/wire/session"
)

type relayLog struct {
	host, method, path string
	stage              string
	info               HostInfo
	epoch              uint64
	inflight           int
	probeTime          time.Duration
	cause              error
}

type replySummary struct {
	logTarget
	logProblem
	OK      *bool  `json:"ok"`
	Success *bool  `json:"success"`
	Warning string `json:"warning"`
}

func (r replySummary) failed() bool {
	if r.OK != nil && !*r.OK || r.Success != nil && !*r.Success {
		return true
	}
	switch string(r.Error) {
	case "", "false", "null", `""`:
		return false
	}
	return true
}

// Relay success only means an HTTP reply arrived. Host reports Agent
// rejections as HTTP 200 with ok:false, possibly with a JSON-RPC code.
func (r *relayLog) outcome(resp RelayResponse, err error, fields *logFields) (int, string, logTarget) {
	if err != nil {
		status := 500
		var re *RelayError
		if errors.As(err, &re) {
			status = re.Status
			fields.add("code", re.Code)
		}
		fields.detail("error", err.Error())
		if r.cause != nil {
			fields.detail("cause", r.cause.Error())
		}
		if status == 499 {
			return status, "cancelled", logTarget{}
		}
		return status, "relay_error", logTarget{}
	}

	status := resp.Status
	if status < 100 || status > 599 {
		fields.add("raw_status", fmt.Sprint(status))
		return http.StatusBadGateway, "invalid_response", logTarget{}
	}
	httpError := status < 200 || status >= 300
	if len(resp.Body) > diagnosticBodyLimit {
		fields.add("inspection", "size_limit")
		if httpError {
			return status, "host_error", logTarget{}
		}
		return status, "http_ok", logTarget{}
	}
	var reply struct {
		replySummary
		Result replySummary `json:"result"`
	}
	decodeErr := json.Unmarshal(resp.Body, &reply)
	if httpError || reply.failed() {
		reply.logProblem.describe(fields)
		return status, "host_error", reply.logTarget
	}
	if status == http.StatusNoContent && r.path != capri.CreatePath {
		return status, "ok", logTarget{}
	}
	// Unrelated fields (notably result arrays) can have other valid shapes.
	if _, invalid := decodeErr.(*json.SyntaxError); invalid {
		fields.detail("error", "invalid JSON response")
		return status, "invalid_response", logTarget{}
	}
	if reply.Result.failed() {
		fields.add("envelope", "result")
		reply.Result.logProblem.describe(fields)
		return status, "host_error", reply.logTarget
	}
	if r.path == capri.CreatePath && strings.TrimSpace(reply.SessionID) == "" {
		fields.detail("error", "missing sessionId")
		return status, "invalid_response", reply.logTarget
	}
	if warning := cmp.Or(reply.Warning, reply.Result.Warning); warning != "" {
		fields.detail("warning", warning)
		return status, "warning", reply.logTarget
	}
	return status, "ok", reply.logTarget
}

func (r *relayLog) end(boot uint64, reqID string, body []byte, resp RelayResponse, err error, duration time.Duration) {
	var fields logFields
	status, outcome, target := r.outcome(resp, err, &fields)
	if err == nil {
		r.stage = "response"
	}
	problem := outcome != "ok" && outcome != "http_ok"
	if problem {
		fields.add("host_name", diagnosticText(r.info.HostName))
		fields.add("host_version", diagnosticText(r.info.Version))
		fmt.Fprintf(&fields.Builder, " online=%t ready=%t busy=%t booting=%t inflight=%d", r.info.Online, r.info.Ready, r.info.Busy, r.info.Booting, r.inflight)
	}
	if r.probeTime > 0 {
		fmt.Fprintf(&fields.Builder, " probe_ms=%d", r.probeTime.Milliseconds())
	}
	if problem || r.path == capri.CreatePath || r.path == capri.PromptPath {
		var request struct {
			logTarget
			Model  string `json:"runtimeModel"`
			Effort string `json:"runtimeEffort"`
			Mode   struct {
				Permission string `json:"permission"`
			} `json:"runtimeMode"`
		}
		if len(body) > 0 && len(body) <= diagnosticBodyLimit {
			_ = json.Unmarshal(body, &request)
		}
		target.RuntimeID = cmp.Or(request.RuntimeID, target.RuntimeID)
		target.SessionID = cmp.Or(request.SessionID, target.SessionID)
		target.PromptID = cmp.Or(request.PromptID, request.Meta.PromptID, target.PromptID)
		fields.target(target)
		if r.path == capri.CreatePath {
			fields.add("model", diagnosticText(request.Model))
			fields.add("effort", diagnosticText(request.Effort))
			fields.add("permission", diagnosticText(request.Mode.Permission))
		}
	}
	log.Printf("[relay] req=%s boot=%d host=%s end status=%d bytes=%d duration_ms=%d method=%s path=%s stage=%s outcome=%s epoch=%d%s",
		reqID, boot, r.host, status, len(resp.Body), duration.Milliseconds(), r.method, r.path, r.stage, outcome, r.epoch, fields.String())
}
