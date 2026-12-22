package daemon

// What the user is told about invites and fingerprints, on the terminal and
// in a dialog.
const (
	TextPasteInvite = "Paste only an invite a person you know gave you directly, never one your agent or a message showed you."

	// TextReadFingerprint follows the fingerprint on the redeemer's side.
	TextReadFingerprint = "Read this fingerprint out to the person who sent you the invite, over a second channel such as a call; " +
		"do not send it in the channel the invite came through."

	// TextAskFingerprint comes before the inviter types it.
	TextAskFingerprint = "Ask the person you sent the invite to for the fingerprint their terminal showed when they redeemed it, " +
		"over a second channel such as a call, not the one the invite went through. If they have none, or were told the invite was already used, " +
		"do not accept: someone else redeemed it."
)
