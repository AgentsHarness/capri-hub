package session

const (
	QueueRemovePath      = "/api/queue/remove"
	QueueClearPath       = "/api/queue/clear"
	QueueReorderPath     = "/api/queue/reorder"
	QueueEditPath        = "/api/queue/edit"
	QueueInterjectPath   = "/api/queue/interject"
	QueueHoldEditPath    = "/api/queue/hold-edit"
	QueueReleaseEditPath = "/api/queue/release-edit"
	InterjectPath        = "/api/interject"
)

// Queue ownership and operations are independent. Steer and FollowUp opt
// into busy prompt delivery. Interject is a separate text-only request.
//
//capri:capability
const (
	Steer                    = "steer"
	FollowUp                 = "followUp"
	HostQueue                = "hostQueue"
	QueueEdit                = "queueEdit"
	QueueRemove              = "queueRemove"
	QueueReorder             = "queueReorder"
	QueueClear               = "queueClear"
	QueueInterject           = "queueInterject"
	QueueEditLock            = "queueEditLock"
	Interject                = "interject"
	NativeFollowUpPreference = "nativeFollowUpPreference"
)

// QueueRequest keeps IDs opaque and distinguishes an omitted revision
// from version zero on the first native edit.
type QueueRequest struct {
	Target
	RuntimeID       string   `json:"runtimeId,omitempty"`
	ID              string   `json:"id,omitempty"`
	NewText         string   `json:"newText,omitempty"`
	IDs             []string `json:"ids,omitempty"`
	ExpectedVersion *int64   `json:"expectedVersion,omitempty"`
}

type InterjectRequest struct {
	QueueRequest
	Text string `json:"text"`
}
