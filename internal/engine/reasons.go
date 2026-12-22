// Package engine turns rule outputs and entry point coverage into rule statuses, complete
// findings with stable fingerprints, and the exit code (SPEC §4, §7.2, §10.2).
package engine

// Reason codes are the only vocabulary that explains incomplete coverage in outputs: never
// free text taken from a scanned file (SPEC §2.3).
const (
	ReasonAmbiguousBoolean       = "AmbiguousBoolean"
	ReasonDiscoveryIncomplete    = "DiscoveryIncomplete"
	ReasonDuplicateKey           = "DuplicateKey"
	ReasonDynamicStructure       = "DynamicStructure"
	ReasonDynamicValue           = "DynamicValue"
	ReasonExternalTemplate       = "ExternalTemplate"
	ReasonLimitAgentCommands     = "LimitAgentCommands"
	ReasonLimitDepth             = "LimitDepth"
	ReasonLimitFileCount         = "LimitFileCount"
	ReasonLimitFileSize          = "LimitFileSize"
	ReasonLimitInclusions        = "LimitInclusions"
	ReasonLimitNodes             = "LimitNodes"
	ReasonLimitTotalBytes        = "LimitTotalBytes"
	ReasonLinkNotFollowed        = "LinkNotFollowed"
	ReasonNoEntryPoints          = "NoEntryPoints"
	ReasonPathOutsideRoot        = "PathOutsideRoot"
	ReasonPropagationDepth       = "PropagationDepth"
	ReasonTemplateCycle          = "TemplateCycle"
	ReasonTemplateNotFound       = "TemplateNotFound"
	ReasonUnknownTaskVersion     = "UnknownTaskVersion"
	ReasonUnmodeledTask          = "UnmodeledTask"
	ReasonUnreadable             = "Unreadable"
	ReasonUnresolvedTemplatePath = "UnresolvedTemplatePath"
	ReasonUnsupportedYaml        = "UnsupportedYaml"
)

var knownReasons = map[string]bool{}

func init() {
	for _, r := range []string{
		ReasonAmbiguousBoolean, ReasonDiscoveryIncomplete, ReasonDuplicateKey, ReasonDynamicStructure, ReasonDynamicValue,
		ReasonExternalTemplate, ReasonLimitAgentCommands, ReasonLimitDepth, ReasonLimitFileCount, ReasonLimitFileSize,
		ReasonLimitInclusions, ReasonLimitNodes, ReasonLimitTotalBytes, ReasonLinkNotFollowed,
		ReasonNoEntryPoints, ReasonPathOutsideRoot, ReasonPropagationDepth, ReasonTemplateCycle,
		ReasonTemplateNotFound, ReasonUnknownTaskVersion, ReasonUnmodeledTask, ReasonUnreadable,
		ReasonUnresolvedTemplatePath, ReasonUnsupportedYaml,
	} {
		knownReasons[r] = true
	}
}

// KnownReason reports whether code is in the reason catalog.
func KnownReason(code string) bool { return knownReasons[code] }
