package session

// Queue ownership and operations are independent. Steer and FollowUp opt
// into busy prompt delivery. Interject is a separate text-only request.
const (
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

// QueueRequest keeps IDs opaque and distinguishes an omitted legacy version
// from version zero on the first native edit.
type QueueRequest struct {
	Target
	RuntimeID       string   `json:"runtimeId,omitempty"`
	ID              string   `json:"id,omitempty"`
	NewText         string   `json:"newText,omitempty"`
	IDs             []string `json:"ids,omitempty"`
	ExpectedVersion *int64   `json:"expectedVersion,omitempty"`
}
