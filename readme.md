# djebel-rate-limit

Request budgets per route for any djebel site, a page site or a headless one. Every route has a
budget the moment it exists: the plugin ships a sign-in rule and one rule for every other route,
and a site adds or changes rules in its `app.ini`, or a plugin through the filters. The shipped
rules are generic and never name one site's routes.

## Guarding every request

The plugin guards every request by itself, on `app.core.init` at priority 1, ahead of other
plugins' init listeners. A plugin that changes how it works adds its filters when its own file
loads, not from an init listener of its own, which would run too late.

1. It builds the request's params: `module` and `action` from djebel's request segments, `ip` from
   `Dj_App_Request::getUserIP()`, and no user. A site changes them through
   `app.plugin.rate_limit.filter.request_params` (`$ctx['stage']` is `check` or `count`), such as a
   site that strips its own URL prefix, or knows the signed-in user. Params that come back without
   a module or an action leave the request unchecked, the way a site lets its test requests through.
2. It checks the caller's budget. Over it, `app.plugin.rate_limit.action.blocked` fires with the
   params, the rule, the counter that went over, `dry_run` and `is_first`. Only the first request a
   counter turns away in a window is logged, so a flood writes one line and not one per request. It is
   the one with `is_first` set, for a listener that sends an alert.
3. Over the budget, it answers and stops the request with as little as it can: the rule's
   `over_limit_http_code`, 503 by default, no code, no `Retry-After`, and "Request failed. Please
   try again later." with the request's ref, which for the first one is in the log. A caller that knew it
   was limited, or when the window ends, could pace itself just under the budget. A rule with
   `over_limit_reveal` gets the code `app.plugin.rate_limit.over_limit`, "Too many requests" and
   `Retry-After` with the seconds left in the window, for a site whose callers should know. The
   answer is JSON in headless or for an AJAX request, and a plain page otherwise, the way djebel
   answers a missing page. A JSON request under a rule that asks for one gets a fake success
   instead; a page has no answer to fake.
   `app.plugin.rate_limit.filter.over_limit_answer` gets `res_obj`, `http_code` and `headers` to
   shape it, such as a site that answers in its own format.
4. A request it lets through is counted once the client has the response, from an `app/shutdown`
   listener, with how the request went: the request's Result (`Dj_App_Request::getResult()`), which
   the site marks false for a failure its response code does not carry.

```php
Dj_App_Hooks::addFilter('app.plugin.rate_limit.filter.request_params', [ $my_obj, 'filterRateLimitParams' ]);

public function filterRateLimitParams($req_params, $ctx = [])
{
    $new_params = $req_params;
    $new_params['module'] = $my_module;
    $new_params['action'] = $my_action;
    $new_params['user_id'] = $verified_user_id;   // only a user the app has verified

    return $new_params;
}
```

## A dry run

`dry_run = 1` in a site's defaults section watches every rule; in one rule's section, just that
rule. Over the limit, the block action fires with `dry_run` set and the first request is logged,
but the request goes on and is counted, so a rule can be watched before it is enforced.

## Asking and telling directly

```php
$rate_limit_obj = Djebel_Plugin_Rate_Limit::getInstance();

$req_params = [
    'module' => 'users',
    'sub_module' => '',           // optional
    'action' => 'auth',
    'ip' => $visitor_ip,          // the client's address, not a proxy's
    'user_id' => $user_id,        // optional: the signed-in user, from a key the app verified
];

// Before the route runs: reads the counters, adds nothing.
$check_res_obj = $rate_limit_obj->check($req_params);

if (!empty($check_res_obj->over_limit)) {
    // turn the request away; $check_res_obj->rule['over_limit_fake_success'] asks for a fake success
}

// After the response: records the request.
$req_params['is_success'] = $is_success;
$count_res_obj = $rate_limit_obj->count($req_params);
```

The caller decides what over the limit looks like: an error, or a fake success where the rule sets
`over_limit_fake_success`, so brute-force tooling cannot tell a block from a real answer.

## Routes and patterns

A route is `<module>[.<sub_module>]/<action>`: `users/auth`, `users.blocks/block`. Case, `_`, `-`
and spaces are ignored on both sides, so `reset_password`, `resetPassword` and `reset-password`
are one route.

| Pattern | Matches |
|---|---|
| `users/auth` | that route only |
| `users/*` | every action of the `users` module |
| `*/delete` | every action named `delete` |
| `*/send*` | every action starting with `send` |
| `*` | everything |
| `a\|b` | either |

The most specific pattern that matches wins: an exact route, then `prefix*`, then `*suffix` or
`*contains*`, then `*`. Between two of one kind, the first listed wins.

## Rules

Each rule has a name and these fields, written as the name, a dot and the field
(`sign_in.max_requests = 20`), all in one rules section. A rule's name takes letters, digits and
`_`:

| Field | Meaning |
|---|---|
| `pattern` | the routes it covers: one pattern, or several joined with `\|` |
| `max_requests` | requests allowed per IP per window |
| `window_seconds` | the window's length |
| `subnet_max_requests_multiplier` | a subnet (/24 for IPv4, /64 for IPv6) gets this many times `max_requests` |
| `count_successes` | a successful request spends the budget too; off, only failures count |
| `over_limit_fake_success` | over the limit, the caller answers with a fake success |
| `over_limit_http_code` | over the limit, the HTTP status, 400 to 599; 503 when left out or outside that range |
| `over_limit_reveal` | over the limit, the answer names the limit and sends `Retry-After`; off, it says only that the request failed |
| `dry_run` | over the limit, the request is reported and goes on |

The flags take `1`, `true`, `yes` or `on`, and a flag left out is off. A signed-in user gets `max_requests` of their own. A
rule's budget is shared by every route it covers. A rule without a `pattern` or a `max_requests`
limits nothing and is left out.

## The shipped rules

They ship in `default_rules.ini`. Every rule starts from the defaults section and sets only what
differs:

```ini
[plugins.djebel-rate-limit.defaults]
window_seconds = 3600
subnet_max_requests_multiplier = 8
count_successes = 1

[plugins.djebel-rate-limit.rules]
sign_in.pattern = "*/auth|*/login"
sign_in.max_requests = 20
sign_in.count_successes = 0
sign_in.over_limit_fake_success = 1

any.pattern = "*"
any.max_requests = 1200
```

| Rule | Patterns | `max_requests` | Counts |
|---|---|---|---|
| `sign_in` | `*/auth`, `*/login` | 20 | failures, fake success |
| `any` | `*` | 1200 | every request |

When the file cannot be read, it is logged with the code `app.plugin.rate_limit.rules_unreadable`,
the same defaults are used from the plugin's code, and only the rules an app adds through the
filter limit. `getRules([ 'rules_file' => $file, ])` reads another file in the same layout in its
place.

## A site's own rules

A site keeps its own rules in its `app.ini`, in the same two sections as `default_rules.ini`. Its
defaults override the shipped ones, a rule with a shipped name changes only the fields it sets, a
new name adds a rule, and a `max_requests` of 0 switches one off:

```ini
[plugins.djebel-rate-limit.defaults]
window_seconds = 600

[plugins.djebel-rate-limit.rules]
users_delete.pattern = "users/delete"
users_delete.max_requests = 10
users_delete.count_successes = 0
users_delete.over_limit_fake_success = 1

sign_in.max_requests = 5
```

A blank line between rules keeps each one readable as a block.

Project specifics belong there, never in this plugin.

## Adding or replacing a rule in code

```php
Dj_App_Hooks::addFilter('app.plugin.rate_limit.filter.rules', [ $my_obj, 'filterRateLimitRules' ]);

public function filterRateLimitRules($rules, $ctx = [])
{
    $new_rules = $rules;
    $new_rules['web_send'] = [ 'pattern' => 'web/send', 'max_requests' => 10, ];
    $new_rules['sign_in']['max_requests'] = 5;
    $new_rules['any']['max_requests'] = 0;

    return $new_rules;
}
```

A new name adds a rule, an existing name changes it, and a `max_requests` of 0 switches it off. The
defaults fill in whatever a rule leaves out, the rules a listener adds included. `$ctx['route']` is
the route being matched.

`app.plugin.rate_limit.filter.defaults` changes the defaults every rule starts from, a window for
every rule say, without touching each rule.

## Where the counters live

In djebel's cache, under the `djebel-rate-limit` dir, through `Dj_App_Cache::get()` and
`Dj_App_Cache::increment()`. The cache counts in APCu where the running PHP has it, atomically and
without files, and in locked files otherwise, such as on a command line. Each counter lives until
its window ends. Another store, such as Valkey, comes in through the cache's own
`app.cache.backend` filter, and this plugin needs no change for it.

`Dj_App_Cache::removeAll([ 'plugin' => 'djebel-rate-limit', ])` clears every counter.

## Addresses never limited

An allowed address, such as a site's own server, is never checked or counted. The plugin limits;
it never blocks an address outright, which is the web server's or the firewall's job. Addresses and
CIDR ranges, IPv4 or IPv6, separated by commas or spaces:

```ini
[plugins.djebel-rate-limit.allowed]
ips = "203.0.113.7, 198.51.100.0/24"
```

A plugin adds its own through `app.plugin.rate_limit.filter.allowed_ips`, which gets a list whose
entries are each a string or an array; a listener appends, so the site's entries stay. An entry
that does not parse matches nothing, so a mistyped one leaves its address limited.

## Unblocking

`unblock()` gives one caller its budget back in the current window by removing its counters: an
IP with its subnet, and a user, under one rule or every rule:

```php
$unblock_params = [ 'ip' => $ip, 'user_id' => $user_id, 'rule' => 'sign_in', ];   // ip or user_id; rule optional
$unblock_res_obj = $rate_limit_obj->unblock($unblock_params);   // cleared_count: how many counters went
```

## Requirements

PHP 7.4 or later, and djebel's core: `Dj_App_Hooks`, `Dj_App_String_Util::matchesPattern()`,
`Dj_App_Util::getField()` and `isEnabled()`, `Dj_App_Cache` with `increment()` and a `remove()`
whose Result says in `removed` whether an entry was there, `Dj_App_Request` with `getUserIP()` and
`getResult()`, the `app/shutdown` context, `Dj_App_Result`, `Dj_App_Log`.

## Tests

From a djebel-app checkout: `php tools/testing/run.php <this plugin's dir>`.
