class_name GSAuthAddressLimits
extends RefCounted

## What one caller address may cost the ticket issuer. Loopback is exempt: it is a reverse proxy, which limits its own callers.

var _bad_per_minute: int
var _max_held: int
var _bad: GSRateLimiter


func _init(bad_per_minute: int, max_held: int) -> void:
	_bad_per_minute = bad_per_minute
	_max_held = max_held
	_bad = GSRateLimiter.new(bad_per_minute / 60.0, float(bad_per_minute))


# hot-script: rules called for each request.
static func is_local(address: String) -> bool:
	return address.begins_with("127.") or address.begins_with("::ffff:127.") \
		or address == "::1" or address == "0:0:0:0:0:0:0:1"


## Whether `address` may open one more connection beside those in `held`.
# hot-script: rules once per accepted connection.
func has_room(held: Array[Dictionary], address: String) -> bool:
	if _max_held <= 0 or is_local(address):
		return true
	return held.filter(func(c: Dictionary) -> bool: return c["address"] == address).size() < _max_held


## Takes one token check from the address before the token is looked at.
# hot-script: rules once per ticket request.
func charge(address: String) -> bool:
	return _bad_per_minute <= 0 or is_local(address) or _bad.allow(address)


## Gives the check back once the token turned out to be good.
# hot-script: rules once per ticket request.
func refund(address: String) -> void:
	if _bad_per_minute > 0 and not is_local(address):
		_bad.allow(address, -1.0)
