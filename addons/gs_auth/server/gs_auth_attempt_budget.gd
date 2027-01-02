class_name GSAuthAttemptBudget
extends RefCounted

## Sign-in attempts per caller. A success gives back its own attempt only; new local profiles are also counted apart and never given back.

var _attempts: GSRateLimiter
var _signups: GSRateLimiter


func _init(attempts_per_minute: int, signups_per_minute: int) -> void:
	_attempts = GSRateLimiter.new(attempts_per_minute / 60.0, float(attempts_per_minute))
	_signups = GSRateLimiter.new(signups_per_minute / 60.0, float(signups_per_minute))


## Counts one attempt: -1 when it may go ahead, otherwise the seconds to wait.
# hot-script: rules once per sign-in.
func take(key: Variant, credential: Dictionary) -> float:
	if not _attempts.allow(key):
		return _attempts.retry_after(key)
	if credential.has("local_profile_new") and not _signups.allow(key):
		return _signups.retry_after(key)
	return -1.0


# hot-script: rules once per successful sign-in.
func refund(key: Variant) -> void:
	_attempts.allow(key, -1.0)
