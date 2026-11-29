package model

import (
	"fmt"
	"io"
)

// These DTOs are sent only on authenticated private callbacks. In particular,
// Parent.LeaseOwner is a private lease identity, never routine diagnostic text.
// JSON remains the exact explicit callback/hash DTO; SDK public Output omits it.
func (CapacityNativeWorkerAdmittedRetirementParent) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private admitted retirement parent]")
}
func (CapacityNativeWorkerAdmittedRetirementContext) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private admitted retirement context]")
}
func (CapacityNativeWorkerAdmittedRetirementRead) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private admitted retirement read]")
}
