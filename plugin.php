<?php
/*
plugin_name: Djebel Rate Limit
plugin_uri: https://djebel.com/plugins/djebel-rate-limit
description: Request budgets per route (Djebel_Plugin_Rate_Limit): route patterns with smart defaults by kind of action, read from default_rules.ini, one filter that adds or replaces a rule, and counters per IP, subnet and signed-in user, kept in djebel's cache, which counts in APCu where the server has it and in files otherwise.
version: 1.0.0
load_priority: 20
tags: rate limit, security
stable_version: 1.0.0
min_php_ver: 7.4
min_dj_app_ver: 1.0.0
tested_with_dj_app_ver: 1.0.0
author_name: Svetoslav Marinov (Slavi)
company_name: Orbisius
author_uri: https://orbisius.com
text_domain: djebel-plugin-rate-limit
license: gpl2
*/

// The plugin guards every request itself, a page or a headless one (guardRequest()); a site names
// the route, the IP and the user through app.plugin.rate_limit.filter.request_params, added when its
// own plugin file loads, since the guard runs first on app.core.init. Code can also ask and tell:
//   $rate_limit_obj = Djebel_Plugin_Rate_Limit::getInstance();
//   $check_res_obj = $rate_limit_obj->check($req_params);   // over_limit, over_key, rule, count
//   $count_res_obj = $rate_limit_obj->count($req_params);   // after the response, with is_success
// $req_params: module, sub_module (optional), action, ip, user_id (optional), is_success (count).
// On a rule with count_first: take for check(), then the places it hands back for count().

// Priority 1, ahead of the default 20, so a request over its budget is turned away before any
// other plugin's init listener acts on it, a sign-in form handling the POST say.
$rate_limit_obj = Djebel_Plugin_Rate_Limit::getInstance();
Dj_App_Hooks::addAction('app.core.init', [$rate_limit_obj, 'guardRequest'], 1);

// A pre-defined / custom implementation wins: if the class already exists, don't redeclare.
// NOTE: it sits below the wiring because PHP declares a class with no parent before this file's
// first line runs, so this check is true on every load and would skip anything after it.
if (class_exists('Djebel_Plugin_Rate_Limit')) {
    return;
}

/**
 * Request budgets per route. A route is <module>[.<sub_module>]/<action>, matched with case,
 * '_' and '-' ignored on both sides, so 'reset_password' and 'resetPassword' are one route.
 */
class Djebel_Plugin_Rate_Limit
{
    const FILTER_RULES = 'app.plugin.rate_limit.filter.rules';
    const FILTER_DEFAULTS = 'app.plugin.rate_limit.filter.defaults';
    const FILTER_REQUEST_PARAMS = 'app.plugin.rate_limit.filter.request_params';
    const FILTER_OVER_LIMIT_ANSWER = 'app.plugin.rate_limit.filter.over_limit_answer';
    const FILTER_ALLOWED_IPS = 'app.plugin.rate_limit.filter.allowed_ips';
    const FILTER_IS_COUNTED = 'app.plugin.rate_limit.filter.is_counted';
    const ACTION_BLOCKED = 'app.plugin.rate_limit.action.blocked';
    const ACTION_PLACE_TAKEN = 'app.plugin.rate_limit.action.place_taken';
    const ACTION_PLACE_RETURNED = 'app.plugin.rate_limit.action.place_returned';
    const ACTION_UNCOUNTED = 'app.plugin.rate_limit.action.uncounted';

    // The cache dir the counters live in, so removeAll() on it clears every counter and nothing
    // else.
    const CACHE_PLUGIN = 'djebel-rate-limit';

    // 32 hex characters are 128 bits, so two callers never share a counter at any traffic.
    const COUNTER_KEY_LENGTH = 32;

    // Added to a counter's key, for the mark that its budget has turned a request away.
    const MARK_KEY_SUFFIX = '_over';

    // The shipped rules, beside this file: one defaults section every rule starts from, and one
    // rules section whose keys are a rule's name, a dot and the field. The site's options hold the
    // same two sections, under OPTIONS_KEY.
    const DEFAULT_RULES_FILE = 'default_rules.ini';
    const OPTIONS_KEY = 'plugins.djebel-rate-limit';
    const DEFAULTS_SECTION = self::OPTIONS_KEY . '.defaults';
    const RULES_SECTION = self::OPTIONS_KEY . '.rules';
    const ALLOWED_SECTION = self::OPTIONS_KEY . '.allowed';

    // The file's defaults section, used only when the file cannot be read, so the rules an app adds
    // through the filter still limit. A test keeps the two equal.
    const FALLBACK_DEFAULTS = [
        'window_seconds' => 3600,
        'subnet_max_requests_multiplier' => 8,
        'count_successes' => 1,
    ];

    // The status a turned-away request gets unless its rule sets over_limit_http_code: unavailable
    // for now, with Retry-After telling a real caller when to come back.
    const DEFAULT_OVER_LIMIT_HTTP_CODE = 503;

    const CODE_NO_ROUTE = 'app.plugin.rate_limit.no_route';
    const CODE_NO_CALLER = 'app.plugin.rate_limit.no_caller';
    const CODE_OVER_LIMIT = 'app.plugin.rate_limit.over_limit';
    const CODE_COUNT_FAILED = 'app.plugin.rate_limit.count_failed';
    const CODE_UNBLOCK_FAILED = 'app.plugin.rate_limit.unblock_failed';
    const CODE_RULES_UNREADABLE = 'app.plugin.rate_limit.rules_unreadable';

    // Both prefixes are whole bytes (24 / 8 = 3, 64 / 8 = 8), so a subnet key keeps leading bytes
    // with no masking. IPv6 rotation inside a /64 costs nothing, so the /64 is the person.
    const CIDR_V4_BITS = 24;
    const CIDR_V6_BITS = 64;

    const TIER_EXACT = 1;
    const TIER_PREFIX = 2;
    const TIER_SUFFIX = 3;
    const TIER_ANY = 4;

    public static function getInstance()
    {
        static $instance = null;

        if (is_null($instance)) {
            $instance = new static();
        }

        return $instance;
    }

    /**
     * Guards a request, a page or a headless one, on app.core.init: checks the caller's budget for
     * the route the request params name, answers a caller over it, and counts an allowed request
     * once the client has the response. A request whose params name no route is the site's to leave alone. Over the
     * limit, ACTION_BLOCKED fires first; in a dry run the request then goes on, and is counted.
     * On a rule with count_first the request holds its place in the budget from here on, and the count
     * after the response settles it.
     * An allowed address, getAllowedIps(), is neither checked nor counted.
     * @param array $ctx
     * @return bool true when the request goes on
     */
    public function guardRequest($ctx = [])
    {
        $check_ctx = [ 'stage' => 'check', ];
        $req_params = $this->getRequestParams($check_ctx);
        $user_ip = empty($req_params['ip']) ? '' : $req_params['ip'];
        $allowed_ips = $this->getAllowedIps();
        $is_allowed_ip = $this->isIpListed($user_ip, $allowed_ips);

        if ($is_allowed_ip) {
            return true;
        }

        $check_params = $req_params;
        $check_params['take'] = true;
        $check_res_obj = $this->check($check_params);

        if ($check_res_obj->isError()) {
            return true;
        }

        $is_over_limit = !empty($check_res_obj->over_limit);

        if ($is_over_limit) {
            $is_dry_run = !empty($check_res_obj->rule['dry_run']);

            $mark_params = $req_params;
            $mark_params['rule'] = $check_res_obj->rule;
            $mark_params['over_key'] = $check_res_obj->over_key;
            $is_first = $this->markFirstOverLimit($mark_params);

            $blocked_ctx = [
                'req_params' => $req_params,
                'rule' => $check_res_obj->rule,
                'over_key' => $check_res_obj->over_key,
                'count' => $check_res_obj->count,
                'retry_after' => $check_res_obj->retry_after,
                'dry_run' => $is_dry_run,
                'is_first' => $is_first,
                'is_uncounted' => $check_res_obj->is_uncounted,
            ];

            // Only the first request the budget turns away in its window is logged, so a caller who
            // keeps going does not write a line per request and fill the disk. The request id is
            // the one the answer shows, so a caller's report leads to this line.
            if ($is_first) {
                $log_data = $blocked_ctx;
                $log_data['req_id'] = Dj_App_Util::reqId();
                unset($log_data['req_params']['user_id']);

                Dj_App_Log::info($log_data, __METHOD__);
            }

            Dj_App_Hooks::doAction(Djebel_Plugin_Rate_Limit::ACTION_BLOCKED, $blocked_ctx);

            if ($is_dry_run) {
                Dj_App_Hooks::addShutdownAction([$this, 'countRequest']);

                return true;
            }

            $this->answerOverLimit($blocked_ctx);

            return false;
        }

        // The request's Result is what reaches countRequest() after the response.
        if (!empty($check_res_obj->places)) {
            $req_obj = Dj_App_Request::getInstance();
            $response_res_obj = $req_obj->getResult();
            $response_res_obj->rate_limit_places = $check_res_obj->places;
        }

        Dj_App_Hooks::addShutdownAction([$this, 'countRequest']);

        return true;
    }

    /**
     * The params a request is checked and counted with: module and action from djebel's request
     * segments, the visitor's IP, and no user, each of which a site changes through
     * FILTER_REQUEST_PARAMS, such as an app that strips its own URL prefix or knows the signed-in
     * user. A filter that leaves no module or action leaves the request unchecked.
     * @param array $ctx stage (check or count), res_obj at the count
     * @return array module, sub_module, action, ip, user_id
     */
    public function getRequestParams($ctx = [])
    {
        $req_obj = Dj_App_Request::getInstance();
        $segments = $req_obj->segments();
        $module = empty($segments[0]) ? '' : $segments[0];
        $action = empty($segments[1]) ? '' : $segments[1];
        $user_ip = $req_obj->getUserIP();

        $req_params = [
            'module' => $module,
            'sub_module' => '',
            'action' => $action,
            'ip' => $user_ip,
            'user_id' => '',
        ];

        $filtered_params = Dj_App_Hooks::applyFilter(Djebel_Plugin_Rate_Limit::FILTER_REQUEST_PARAMS, $req_params, $ctx);

        return $filtered_params;
    }

    /**
     * Ends a request that is over its budget: the rule's over_limit_http_code, 503 by default, and
     * a plain "request failed" message that carries the request's ref and names no limit. A rule
     * with over_limit_reveal gets the plugin's code, "Too many requests" and Retry-After set to the
     * seconds left in the window. The answer is JSON for a headless or AJAX request and a plain page
     * otherwise, the way djebel answers a missing page. A JSON request under a rule that asks for
     * one gets a fake success instead, so a brute-force tool cannot tell a block from a real answer;
     * a page has no answer to fake. A request turned away because it couldn't be counted always gets the
     * plain message and 503. FILTER_OVER_LIMIT_ANSWER gets res_obj, http_code and headers to
     * shape it, such as a site that answers in its own format. Sends the answer and exits.
     * @param array $params rule, req_params, over_key, count, retry_after, dry_run, is_uncounted
     * @return void
     */
    public function answerOverLimit($params = [])
    {
        $rule = Dj_App_Util::getField('rule', $params, []);

        // No budget turned it away, so the rule's answers to a caller over the limit would be untrue.
        if (!empty($params['is_uncounted'])) {
            $rule = [];
        }

        $retry_after = Dj_App_Util::getField('retry_after', $params, 0);
        $req_obj = Dj_App_Request::getInstance();
        $is_json = Dj_App_Env::isHeadless() || $req_obj->isAjax();
        $is_fake_success = $is_json && !empty($rule['over_limit_fake_success']);
        $res_obj = new Dj_App_Result();
        $headers = [];

        if ($is_fake_success) {
            $res_obj->status(true);
            $http_code = 200;
        } else {
            $req_id = Dj_App_Util::reqId();
            $http_code = empty($rule['over_limit_http_code']) ? Djebel_Plugin_Rate_Limit::DEFAULT_OVER_LIMIT_HTTP_CODE : $rule['over_limit_http_code'];

            // Naming the limit tells a caller it is being limited, and Retry-After tells it when to
            // come back, so a script can pace itself just under the budget; only a rule that asks
            // gets either.
            if (!empty($rule['over_limit_reveal'])) {
                $over_limit_msg = sprintf('Too many requests. Please try again later. (ref: %s)', $req_id);

                $res_obj->msg($over_limit_msg);
                $res_obj->code(Djebel_Plugin_Rate_Limit::CODE_OVER_LIMIT);

                if ($retry_after > 0) {
                    $headers['Retry-After'] = $retry_after;
                }
            } else {
                $failed_msg = sprintf('Request failed. Please try again later. (ref: %s)', $req_id);

                $res_obj->msg($failed_msg);
            }
        }

        $answer = [
            'res_obj' => $res_obj,
            'http_code' => $http_code,
            'headers' => $headers,
        ];

        $filtered_answer = Dj_App_Hooks::applyFilter(Djebel_Plugin_Rate_Limit::FILTER_OVER_LIMIT_ANSWER, $answer, $params);
        $answer_res_obj = $filtered_answer['res_obj'];
        $answer_headers = $filtered_answer['headers'];

        if ($is_json) {
            $json_params = [
                'http_code' => $filtered_answer['http_code'],
                'headers' => $answer_headers,
            ];

            $req_obj->json($answer_res_obj, $json_params);
        } else {
            $response_res_obj = $req_obj->getResult();
            $response_res_obj->status(false);

            foreach ($answer_headers as $header_name => $header_value) {
                $req_obj->setHeader($header_name, $header_value);
            }

            $req_obj->setResponseCode($filtered_answer['http_code']);
            $req_obj->setContent($answer_res_obj->msg);
            $req_obj->outputContent();

            Dj_App::exit();
        }
    }

    /**
     * Counts a request once the client has the response, from the app/shutdown listener
     * guardRequest() adds: the request's params again, with how the request went and the places it
     * holds. Those come off the request's Result, so none is given back twice.
     * @param array $ctx res_obj, the request's Result, and http_code
     * @return Dj_App_Result as count() reports it
     */
    public function countRequest($ctx = [])
    {
        $response_res_obj = empty($ctx['res_obj']) ? new Dj_App_Result(true) : $ctx['res_obj'];

        $count_ctx = [
            'stage' => 'count',
            'res_obj' => $response_res_obj,
        ];

        $req_params = $this->getRequestParams($count_ctx);
        $req_params['is_success'] = $response_res_obj->isSuccess();
        $req_params['res_obj'] = $response_res_obj;
        $req_params['places'] = $response_res_obj->rate_limit_places;
        $response_res_obj->deleteKey('rate_limit_places');
        $count_res_obj = $this->count($req_params);

        return $count_res_obj;
    }

    /**
     * Gives a caller its budget back in the current window: an IP with its subnet, and a user, under
     * one rule or every rule. Each counter is removed, so the next check finds none to count.
     * @param array $params ip, user_id (at least one of them), rule (a rule's name; every rule when
     *                      left out), now
     * @return Dj_App_Result cleared_count, how many counters were removed; status false when one could
     *                       not be
     */
    public function unblock($params = [])
    {
        $res_obj = new Dj_App_Result();
        $res_obj->cleared_count = 0;

        $ip = empty($params['ip']) ? '' : $params['ip'];
        $user_id = empty($params['user_id']) ? '' : $params['user_id'];

        if (empty($ip) && empty($user_id)) {
            $res_obj->msg('Unblocking needs an IP or a user');
            $res_obj->code(Djebel_Plugin_Rate_Limit::CODE_NO_CALLER);

            return $res_obj;
        }

        $only_rule_name = empty($params['rule']) ? '' : $params['rule'];
        $rules = $this->getRules();
        $cleared_count = 0;
        $is_all_cleared = true;

        foreach ($rules as $rule_name => $rule) {
            if (!empty($only_rule_name) && $rule_name != $only_rule_name) {
                continue;
            }

            $named_rule = $rule;
            $named_rule['name'] = $rule_name;

            $key_params = $params;
            $key_params['rule'] = $named_rule;
            $counter_keys = $this->buildCounterKeys($key_params);

            foreach ($counter_keys as $key_type => $counter_rec) {
                $remove_params = [ 'plugin' => Djebel_Plugin_Rate_Limit::CACHE_PLUGIN, ];
                $remove_res_obj = Dj_App_Cache::remove($counter_rec['key'], $remove_params);

                if ($remove_res_obj->isError()) {
                    $log_data = [ 'rule' => $rule_name, 'key_type' => $key_type, 'code' => $remove_res_obj->code, ];

                    Dj_App_Log::error($log_data, __METHOD__);
                    $is_all_cleared = false;

                    continue;
                }

                if ($remove_res_obj->removed) {
                    $cleared_count++;
                }

                // The mark goes too, or going over again in this window would not be logged. It
                // limits nobody by itself, so one that stays is no failed unblock.
                $mark_key = $counter_rec['key'] . Djebel_Plugin_Rate_Limit::MARK_KEY_SUFFIX;
                $mark_res_obj = Dj_App_Cache::remove($mark_key, $remove_params);

                if ($mark_res_obj->isError()) {
                    $log_data = [ 'rule' => $rule_name, 'key_type' => $key_type, 'code' => $mark_res_obj->code, ];

                    Dj_App_Log::warn($log_data, __METHOD__);
                }
            }
        }

        $res_obj->cleared_count = $cleared_count;

        if ($is_all_cleared) {
            $res_obj->status(true);
        } else {
            $res_obj->code(Djebel_Plugin_Rate_Limit::CODE_UNBLOCK_FAILED);
        }

        return $res_obj;
    }

    /**
     * Whether a request may run: reads the caller's counters for the route's rule. Over is a count
     * that has reached the budget, since the counters hold the hits already made.
     * It adds nothing, unless the caller asks to take a place and the rule has count_first. The
     * places then belong to the request, and go to count() with how it went.
     * @param array $params module, sub_module, action, ip, user_id, now; take, to hold a place in the
     *                      budget from now on
     * @return Dj_App_Result over_limit, over_key (ip, subnet, user or ''), rule (with its name),
     *                       count, max_requests and retry_after (the counter that went over and
     *                       the seconds left in its window, 0 when none did), places (key type =>
     *                       the counter a place was taken in, [] when none was), is_uncounted (over
     *                       only because that counter can't be written and the rule refuses that)
     */
    public function check($params = [])
    {
        $res_obj = new Dj_App_Result();
        $res_obj->over_limit = false;
        $res_obj->over_key = '';
        $res_obj->rule = [];
        $res_obj->count = 0;
        $res_obj->max_requests = 0;
        $res_obj->retry_after = 0;
        $res_obj->places = [];
        $res_obj->is_uncounted = false;

        $route = $this->buildRoute($params);

        if (empty($route)) {
            $res_obj->msg('A route needs a module and an action');
            $res_obj->code(Djebel_Plugin_Rate_Limit::CODE_NO_ROUTE);

            return $res_obj;
        }

        $rule = $this->findRule($route);
        $res_obj->rule = $rule;
        $res_obj->status(true);

        if (empty($rule)) {
            return $res_obj;
        }

        $key_params = $params;
        $key_params['rule'] = $rule;

        $counter_keys = $this->buildCounterKeys($key_params);
        $cache_params = [ 'plugin' => Djebel_Plugin_Rate_Limit::CACHE_PLUGIN, ];
        $over_key = '';
        $count = 0;

        // Read before a place is taken, so a caller who is over costs no write.
        foreach ($counter_keys as $key_type => $counter_rec) {
            $stored_count = Dj_App_Cache::get($counter_rec['key'], $cache_params);
            $count = (int) $stored_count;

            if ($count >= $counter_rec['max_requests']) {
                $over_key = $key_type;

                break;
            }
        }

        $is_taking = !empty($params['take']) && !empty($rule['count_first']);

        if (empty($over_key) && $is_taking) {
            $take_params = [
                'counter_keys' => $counter_keys,
                'rule' => $rule,
                'req_params' => $params,
            ];

            $take_res_obj = $this->takePlaces($take_params);
            $over_key = $take_res_obj->over_key;
            $count = $take_res_obj->count;
            $res_obj->places = $take_res_obj->places;
            $res_obj->is_uncounted = $take_res_obj->is_uncounted;
        }

        if (!empty($over_key)) {
            $res_obj->over_limit = true;
            $res_obj->over_key = $over_key;
            $res_obj->count = $count;
            $res_obj->max_requests = $counter_keys[$over_key]['max_requests'];
            $res_obj->retry_after = $counter_keys[$over_key]['ttl'];
        }

        return $res_obj;
    }

    /**
     * Takes a request's place in each of its counters before the request runs. Requests that arrive
     * together all read the same count, but no two of them get the same place. One that finds a
     * counter full is turned away and holds nothing, and so is one a counter can't be written for, where
     * the rule has refuse_uncounted. ACTION_PLACE_TAKEN fires for a request that holds its places.
     * @param array $params counter_keys (as buildCounterKeys() returns them), rule, req_params
     * @return Dj_App_Result places (key type => counter, [] for a request turned away), over_key (the
     *                       counter that turned it away, '' when none did), count (the hits it already
     *                       held), is_uncounted (it could not be written)
     */
    public function takePlaces($params = [])
    {
        $res_obj = new Dj_App_Result(true);
        $res_obj->over_key = '';
        $res_obj->count = 0;
        $res_obj->is_uncounted = false;

        $rule = $params['rule'];
        $req_params = $params['req_params'];
        $places = [];

        foreach ($params['counter_keys'] as $key_type => $counter_rec) {
            $add_params = [
                'counter_rec' => $counter_rec,
                'key_type' => $key_type,
                'rule' => $rule,
                'req_params' => $req_params,
            ];

            $add_res_obj = $this->addToCounter($add_params);

            if ($add_res_obj->isError()) {
                if (empty($rule['refuse_uncounted'])) {
                    continue;
                }

                $res_obj->over_key = $key_type;
                $res_obj->is_uncounted = true;

                break;
            }

            $places[$key_type] = $counter_rec;

            if ($add_res_obj->count > $counter_rec['max_requests']) {
                $res_obj->over_key = $key_type;
                $res_obj->count = $add_res_obj->count - 1;

                break;
            }
        }

        $place_params = [
            'places' => $places,
            'rule' => $rule,
            'req_params' => $req_params,
        ];

        if (!empty($res_obj->over_key)) {
            // Best effort: one that can't be given back is logged, and free again when its window ends.
            $this->returnPlaces($place_params);
        } elseif (!empty($places)) {
            $res_obj->places = $places;
            Dj_App_Hooks::doAction(Djebel_Plugin_Rate_Limit::ACTION_PLACE_TAKEN, $place_params);
        }

        return $res_obj;
    }

    /**
     * Gives places back to the counters they were taken in.
     * @param array $params places (as check() returns them), rule, req_params
     * @return Dj_App_Result places, those given back; status false when one could not be
     */
    public function returnPlaces($params = [])
    {
        $res_obj = new Dj_App_Result(true);
        $returned_places = [];

        foreach ($params['places'] as $key_type => $place) {
            $give_params = [
                'counter_rec' => $place,
                'key_type' => $key_type,
                'by' => -1,
                'rule' => $params['rule'],
                'req_params' => $params['req_params'],
            ];

            $give_res_obj = $this->addToCounter($give_params);

            if ($give_res_obj->isError()) {
                $res_obj->status(false);
                $res_obj->code(Djebel_Plugin_Rate_Limit::CODE_COUNT_FAILED);

                continue;
            }

            $returned_places[$key_type] = $place;
        }

        $res_obj->places = $returned_places;

        return $res_obj;
    }

    /**
     * Adds to one counter, or gives back with a negative by. A counter that can't be written is logged,
     * and ACTION_UNCOUNTED fires for it.
     * @param array $params counter_rec (one of those buildCounterKeys() returns), key_type, by (1 when
     *                      left out), rule, req_params
     * @return Dj_App_Result count, the counter's new count
     */
    public function addToCounter($params = [])
    {
        $counter_rec = $params['counter_rec'];

        $inc_params = [
            'plugin' => Djebel_Plugin_Rate_Limit::CACHE_PLUGIN,
            'ttl' => $counter_rec['ttl'],
            'by' => empty($params['by']) ? 1 : $params['by'],
        ];

        $inc_res_obj = Dj_App_Cache::increment($counter_rec['key'], $inc_params);

        if ($inc_res_obj->isError()) {
            $log_data = [ 'code' => $inc_res_obj->code, 'key_type' => $params['key_type'], 'msg' => $inc_res_obj->msg, ];

            Dj_App_Log::error($log_data, __METHOD__);

            $uncounted_ctx = [
                'req_params' => $params['req_params'],
                'rule' => $params['rule'],
                'key_type' => $params['key_type'],
                'code' => $inc_res_obj->code,
            ];

            Dj_App_Hooks::doAction(Djebel_Plugin_Rate_Limit::ACTION_UNCOUNTED, $uncounted_ctx);
        }

        return $inc_res_obj;
    }

    /**
     * Records one request against the caller's counters. A success counts only where the rule
     * sets count_successes, so a person who gets it right is never limited on a guarded route.
     * Counting is best effort: a store that fails is logged and never fails the request.
     * A place the request holds is its count already: it stays when the request spends that counter,
     * and goes back when it doesn't. Only what holds no place yet is added, such as a user known only
     * now. A request with places is counted in the window it began in, however long it took.
     * ACTION_PLACE_RETURNED fires for the places that went back.
     * @param array $params module, sub_module, action, ip, user_id, is_success, now; places, as check()
     *                      returned them; res_obj, the request's Result, for FILTER_IS_COUNTED
     * @return Dj_App_Result counted (whether anything was recorded); status false when a
     *                       counter could not be written
     */
    public function count($params = [])
    {
        $res_obj = new Dj_App_Result();
        $res_obj->counted = false;

        $places = empty($params['places']) ? [] : $params['places'];
        $rule = [];
        $counter_keys = [];
        $route = $this->buildRoute($params);

        if (empty($route)) {
            $res_obj->msg('A route needs a module and an action');
            $res_obj->code(Djebel_Plugin_Rate_Limit::CODE_NO_ROUTE);
        } else {
            $rule = $this->findRule($route);
            $res_obj->status(true);
        }

        $key_params = $params;
        $key_params['rule'] = $rule;

        if (!empty($rule) && $this->isCounted($key_params)) {
            if (!empty($places)) {
                $first_place = reset($places);
                $key_params['now'] = $first_place['now'];
            }

            $counter_keys = $this->buildCounterKeys($key_params);
        }

        $unspent_places = [];

        foreach ($places as $key_type => $place) {
            $counter_key = empty($counter_keys[$key_type]) ? '' : $counter_keys[$key_type]['key'];

            // Strict: == reads two hashes such as 0e12 and 0e34 as the same number, zero.
            if ($counter_key === $place['key']) {
                $res_obj->counted = true;
                unset($counter_keys[$key_type]);
            } else {
                $unspent_places[$key_type] = $place;
            }
        }

        if (!empty($unspent_places)) {
            $return_params = [
                'places' => $unspent_places,
                'rule' => $rule,
                'req_params' => $params,
            ];

            $return_res_obj = $this->returnPlaces($return_params);

            if ($return_res_obj->isError()) {
                $res_obj->status(false);
                $res_obj->code($return_res_obj->code);
            }

            if (!empty($return_res_obj->places)) {
                $returned_ctx = [
                    'req_params' => $params,
                    'places' => $return_res_obj->places,
                ];

                Dj_App_Hooks::doAction(Djebel_Plugin_Rate_Limit::ACTION_PLACE_RETURNED, $returned_ctx);
            }
        }

        foreach ($counter_keys as $key_type => $counter_rec) {
            $add_params = [
                'counter_rec' => $counter_rec,
                'key_type' => $key_type,
                'rule' => $rule,
                'req_params' => $params,
            ];

            $add_res_obj = $this->addToCounter($add_params);

            if ($add_res_obj->isError()) {
                $res_obj->status(false);
                $res_obj->code(Djebel_Plugin_Rate_Limit::CODE_COUNT_FAILED);
            }

            $res_obj->counted = true;
        }

        return $res_obj;
    }

    /**
     * Whether a request spends its budget, now that it has run: a failure does, and a success where the
     * rule sets count_successes. FILTER_IS_COUNTED can say otherwise, such as for a fault of the site's
     * own; a listener that returns nothing changes nothing.
     * @param array $params the request's params as count() gets them, and rule
     * @return bool
     */
    public function isCounted($params = [])
    {
        $rule = $params['rule'];
        $is_counted = empty($params['is_success']) || !empty($rule['count_successes']);

        $counted_ctx = [
            'rule' => $rule,
            'req_params' => $params,
            'res_obj' => empty($params['res_obj']) ? null : $params['res_obj'],
        ];

        $filtered_is_counted = Dj_App_Hooks::applyFilter(Djebel_Plugin_Rate_Limit::FILTER_IS_COUNTED, $is_counted, $counted_ctx);

        // Null would read as no, and every failure would then be free.
        if (!is_null($filtered_is_counted)) {
            $is_counted = !empty($filtered_is_counted);
        }

        return $is_counted;
    }

    /**
     * Every rule, ready to match: the rules from DEFAULT_RULES_FILE's rules section (its dotted
     * keys grouped by groupRuleFields()), changed or added by the site's options in the same layout,
     * then by the rules filter, each merged over the defaults (the
     * file's, overridden by the site's, then by the defaults filter), so a rule sets only what
     * differs. Each comes back with int max_requests, window_seconds and
     * subnet_max_requests_multiplier, boolean count_successes, count_first, refuse_uncounted,
     * over_limit_fake_success, over_limit_reveal and dry_run, and an over_limit_http_code from 400
     * to 599, however the file or a listener spelled them. A rule without a pattern or a budget limits
     * nothing and is left out, so a listener switches a rule off with a max_requests of 0; one
     * left without a positive window or multiplier is left out too.
     * A defaults file that cannot be read, or holds nothing, is logged; FALLBACK_DEFAULTS then
     * stands in for its defaults section, and the filter's rules are all that is left.
     * @param array $ctx route; rules_file, a file in DEFAULT_RULES_FILE's layout read in its place
     * @return array rule name => pattern, max_requests, window_seconds,
     *               subnet_max_requests_multiplier, count_successes, count_first,
     *               refuse_uncounted, over_limit_fake_success, over_limit_reveal,
     *               over_limit_http_code, dry_run
     */
    public function getRules($ctx = [])
    {
        $shipped_rules_file = __DIR__ . '/' . Djebel_Plugin_Rate_Limit::DEFAULT_RULES_FILE;
        $rules_file = Dj_App_Util::getField('rules_file', $ctx, $shipped_rules_file);

        // Checked first because parse_ini_file() also raises a PHP warning for a missing file, on
        // every request, beside this method's own log line.
        // RAW hands every value back as written, so a pattern's '|' and '*' are never read as
        // INI operators.
        if (is_readable($rules_file)) {
            $parsed_sections = parse_ini_file($rules_file, true, INI_SCANNER_RAW);
        } else {
            $parsed_sections = [];
        }

        if (empty($parsed_sections)) {
            $log_data = [ 'code' => Djebel_Plugin_Rate_Limit::CODE_RULES_UNREADABLE, 'file' => $rules_file, ];

            Dj_App_Log::error($log_data, __METHOD__);
            $parsed_sections = [];
            $defaults = Djebel_Plugin_Rate_Limit::FALLBACK_DEFAULTS;
        } else {
            $defaults = Dj_App_Util::getField(Djebel_Plugin_Rate_Limit::DEFAULTS_SECTION, $parsed_sections, []);
        }

        $file_rule_fields = Dj_App_Util::getField(Djebel_Plugin_Rate_Limit::RULES_SECTION, $parsed_sections, []);
        $rules = $this->groupRuleFields($file_rule_fields);

        // The site's options change what ships: their defaults override the file's, and a rule of
        // a shipped name changes only the fields it sets.
        $options_obj = Dj_App_Options::getInstance();
        $site_defaults = $options_obj->get(Djebel_Plugin_Rate_Limit::DEFAULTS_SECTION, []);
        $site_rule_fields = $options_obj->get(Djebel_Plugin_Rate_Limit::RULES_SECTION, []);

        if (is_array($site_defaults)) {
            $defaults = array_merge($defaults, $site_defaults);
        }

        if (is_array($site_rule_fields)) {
            $site_rules = $this->groupRuleFields($site_rule_fields);

            foreach ($site_rules as $rule_name => $site_rule) {
                $shipped_rule = empty($rules[$rule_name]) ? [] : $rules[$rule_name];
                $rules[$rule_name] = array_merge($shipped_rule, $site_rule);
            }
        }

        $defaults = Dj_App_Hooks::applyFilter(Djebel_Plugin_Rate_Limit::FILTER_DEFAULTS, $defaults, $ctx);
        $rules = Dj_App_Hooks::applyFilter(Djebel_Plugin_Rate_Limit::FILTER_RULES, $rules, $ctx);
        $ready_rules = [];

        foreach ($rules as $rule_name => $rule) {
            if (!is_array($rule)) {
                continue;
            }

            $merged_rule = array_merge($defaults, $rule);
            $pattern = Dj_App_Util::getField('pattern', $merged_rule);
            $max_requests = Dj_App_Util::getField('max_requests', $merged_rule, 0);

            if (empty($pattern) || $max_requests <= 0) {
                continue;
            }

            $window_seconds = Dj_App_Util::getField('window_seconds', $merged_rule, 0);
            $subnet_max_requests_multiplier = Dj_App_Util::getField('subnet_max_requests_multiplier', $merged_rule, 0);

            // The counter keys need both: a window of 0 would divide by zero, and a multiplier of 0
            // would close the subnet before its first request.
            if ($window_seconds <= 0 || $subnet_max_requests_multiplier <= 0) {
                continue;
            }

            $count_successes = Dj_App_Util::getField('count_successes', $merged_rule);
            $count_first = Dj_App_Util::getField('count_first', $merged_rule);
            $refuse_uncounted = Dj_App_Util::getField('refuse_uncounted', $merged_rule);
            $over_limit_fake_success = Dj_App_Util::getField('over_limit_fake_success', $merged_rule);
            $over_limit_reveal = Dj_App_Util::getField('over_limit_reveal', $merged_rule);
            $dry_run = Dj_App_Util::getField('dry_run', $merged_rule);
            $is_count_successes = Dj_App_Util::isEnabled($count_successes);
            $is_count_first = Dj_App_Util::isEnabled($count_first);
            $is_refuse_uncounted = Dj_App_Util::isEnabled($refuse_uncounted);
            $is_over_limit_fake_success = Dj_App_Util::isEnabled($over_limit_fake_success);
            $is_over_limit_reveal = Dj_App_Util::isEnabled($over_limit_reveal);
            $is_dry_run = Dj_App_Util::isEnabled($dry_run);
            $over_limit_http_code = Dj_App_Util::getField('over_limit_http_code', $merged_rule, Djebel_Plugin_Rate_Limit::DEFAULT_OVER_LIMIT_HTTP_CODE);

            // Anything outside the error range would tell the caller the request went through.
            if ($over_limit_http_code < 400 || $over_limit_http_code > 599) {
                $over_limit_http_code = Djebel_Plugin_Rate_Limit::DEFAULT_OVER_LIMIT_HTTP_CODE;
            }

            $ready_rules[$rule_name] = [
                'pattern' => $pattern,
                'max_requests' => $max_requests,
                'window_seconds' => $window_seconds,
                'subnet_max_requests_multiplier' => $subnet_max_requests_multiplier,
                'count_successes' => $is_count_successes,
                'count_first' => $is_count_first,
                'refuse_uncounted' => $is_refuse_uncounted,
                'over_limit_fake_success' => $is_over_limit_fake_success,
                'over_limit_reveal' => $is_over_limit_reveal,
                'over_limit_http_code' => $over_limit_http_code,
                'dry_run' => $is_dry_run,
            ];
        }

        return $ready_rules;
    }

    /**
     * The rules a rules section holds, from its dotted keys: sign_in.pattern and
     * sign_in.max_requests become one rule, sign_in, with those two fields. Both INI parsers keep
     * such a key whole, so the rule's name is the part before the first dot. A key without a dot,
     * or one that starts with it, names no rule and is left out.
     * @param array $rule_fields the section, its keys as written
     * @return array rule name => fields
     */
    public function groupRuleFields($rule_fields = [])
    {
        $rules = [];

        foreach ($rule_fields as $field_key => $field_value) {
            $dot_pos = strpos($field_key, '.');

            if (empty($dot_pos)) {
                continue;
            }

            $rule_name = substr($field_key, 0, $dot_pos);
            $field_name = substr($field_key, $dot_pos + 1);
            $rules[$rule_name][$field_name] = $field_value;
        }

        return $rules;
    }

    /**
     * The rule a route falls under: the most specific pattern that matches, the first listed
     * between two of one kind. The route is compared in normalizeName()'s form, so Users/reset_password
     * and users/resetPassword fall under the same rule.
     * @param string $route <module>[.<sub_module>]/<action>, in any case or spelling
     * @return array the rule with its 'name' added, or [] when none matches
     */
    public function findRule($route)
    {
        $found_rule = [];
        $found_tier = 0;
        $route_norm = $this->normalizeName($route);
        $rules_ctx = [ 'route' => $route_norm, ];
        $rules = $this->getRules($rules_ctx);

        foreach ($rules as $rule_name => $rule) {
            $alternatives = explode('|', $rule['pattern']);

            foreach ($alternatives as $alternative) {
                $alternative_norm = $this->normalizeName($alternative);
                $is_match = Dj_App_String_Util::matchesPattern($route_norm, $alternative_norm);

                if (empty($is_match)) {
                    continue;
                }

                $tier = $this->getPatternTier($alternative_norm);

                if (empty($found_tier) || $tier < $found_tier) {
                    $found_tier = $tier;
                    $found_rule = $rule;
                    $found_rule['name'] = $rule_name;
                }
            }

            // Nothing beats an exact match.
            if ($found_tier == Djebel_Plugin_Rate_Limit::TIER_EXACT) {
                break;
            }
        }

        return $found_rule;
    }

    /**
     * How specific a pattern is, lower being more specific.
     * @param string $pattern one alternative, normalized
     * @return int a TIER_* value
     */
    public function getPatternTier($pattern)
    {
        if ($pattern == '*') {
            return Djebel_Plugin_Rate_Limit::TIER_ANY;
        }

        $star_pos = strpos($pattern, '*');

        if ($star_pos === false) {
            return Djebel_Plugin_Rate_Limit::TIER_EXACT;
        }

        if ($star_pos == 0) {
            return Djebel_Plugin_Rate_Limit::TIER_SUFFIX;
        }

        return Djebel_Plugin_Rate_Limit::TIER_PREFIX;
    }

    /**
     * The route a request names: <module>[.<sub_module>]/<action>, normalized. The sub-module
     * joins with a dot, so the one slash always comes before the action and '*' + '/send*' can
     * only mean an action that starts with "send".
     * @param array $params module, sub_module, action
     * @return string '' when the module or the action is missing
     */
    public function buildRoute($params = [])
    {
        $module = empty($params['module']) ? '' : $params['module'];
        $sub_module = empty($params['sub_module']) ? '' : $params['sub_module'];
        $action = empty($params['action']) ? '' : $params['action'];

        if (empty($module) || empty($action)) {
            return '';
        }

        $has_sub_module = !empty($sub_module);

        if ($has_sub_module) {
            $scope = $module . '.' . $sub_module;
        } else {
            $scope = $module;
        }

        $route = $scope . '/' . $action;
        $route = $this->normalizeName($route);

        return $route;
    }

    /**
     * A name with case, '_', '-' and spaces dropped, the form routes and patterns are compared in.
     * @param string $name
     * @return string
     */
    public function normalizeName($name)
    {
        $name_norm = strtolower($name);
        $name_norm = str_replace([ '_', '-', ' ', ], '', $name_norm);

        return $name_norm;
    }

    /**
     * The counters a request spends: its IP, its subnet at the rule's
     * subnet_max_requests_multiplier times the budget, and its signed-in user when there is one.
     * Each is named after the rule that matched, so a wildcard rule's budget is shared by every
     * route it covers and an exact one is its own route's; the window's number in the name starts
     * a fresh count when the window rolls. Each key is a hash of that name, ready to hand to the
     * cache, and lives until its window ends.
     * @param array $params rule (as findRule() returns it), ip, user_id, now
     * @return array key type => key, max_requests, ttl, now (the time they are for); [] without a rule
     */
    public function buildCounterKeys($params = [])
    {
        $rule = Dj_App_Util::getField('rule', $params, []);

        if (empty($rule)) {
            return [];
        }

        $window_seconds = $rule['window_seconds'];
        $max_requests = $rule['max_requests'];
        $now = empty($params['now']) ? time() : $params['now'];
        $bucket = intdiv($now, $window_seconds);
        $expires_at = ($bucket + 1) * $window_seconds;
        $ttl = $expires_at - $now;
        $scope = $rule['name'] . '|' . $window_seconds . '|' . $bucket;
        $counter_keys = [];

        $ip = empty($params['ip']) ? '' : $params['ip'];

        if (!empty($ip)) {
            $subnet_key = $this->getSubnetKey($ip);
            $ip_name = 'ip|' . $ip . '|' . $scope;
            $ip_key = Dj_App_Util::generateHash($ip_name, Djebel_Plugin_Rate_Limit::COUNTER_KEY_LENGTH);
            $subnet_name = 'net|' . $subnet_key . '|' . $scope;
            $subnet_counter_key = Dj_App_Util::generateHash($subnet_name, Djebel_Plugin_Rate_Limit::COUNTER_KEY_LENGTH);
            $subnet_max_requests = $max_requests * $rule['subnet_max_requests_multiplier'];

            $counter_keys['ip'] = [
                'key' => $ip_key,
                'max_requests' => $max_requests,
                'ttl' => $ttl,
                'now' => $now,
            ];

            $counter_keys['subnet'] = [
                'key' => $subnet_counter_key,
                'max_requests' => $subnet_max_requests,
                'ttl' => $ttl,
                'now' => $now,
            ];
        }

        $user_id = empty($params['user_id']) ? '' : $params['user_id'];

        if (!empty($user_id)) {
            $user_name = 'user|' . $user_id . '|' . $scope;
            $user_key = Dj_App_Util::generateHash($user_name, Djebel_Plugin_Rate_Limit::COUNTER_KEY_LENGTH);

            $counter_keys['user'] = [
                'key' => $user_key,
                'max_requests' => $max_requests,
                'ttl' => $ttl,
                'now' => $now,
            ];
        }

        return $counter_keys;
    }

    /**
     * Whether a request is the first one a budget turns away in its window. The counter can't say: it
     * stays where it is while requests are turned away, and a burst can take it past the budget in one
     * go. So the first one leaves a mark beside the counter, for as long as the counter lives.
     * @param array $params rule (as findRule() returns it), over_key, ip, user_id, now
     * @return bool
     */
    public function markFirstOverLimit($params = [])
    {
        $counter_keys = $this->buildCounterKeys($params);
        $counter_rec = $counter_keys[$params['over_key']];
        $mark_key = $counter_rec['key'] . Djebel_Plugin_Rate_Limit::MARK_KEY_SUFFIX;
        $cache_params = [ 'plugin' => Djebel_Plugin_Rate_Limit::CACHE_PLUGIN, ];
        $mark = Dj_App_Cache::get($mark_key, $cache_params);

        // Read before it is written, so a caller who keeps going costs no write.
        if (!empty($mark)) {
            return false;
        }

        $cache_params['ttl'] = $counter_rec['ttl'];
        $mark_res_obj = Dj_App_Cache::increment($mark_key, $cache_params);

        // A mark that can't be kept makes each request a first one: a line too many beats none.
        $is_first = $mark_res_obj->isError() || $mark_res_obj->count == 1;

        return $is_first;
    }

    /**
     * The /24 (IPv4) or /64 (IPv6) network an IP sits in, as hex, so callers rotating addresses
     * inside one range share a counter. An address that does not parse is its own key.
     * @param string $ip
     * @return string
     */
    public function getSubnetKey($ip)
    {
        $valid_ip = filter_var($ip, FILTER_VALIDATE_IP);

        if (empty($valid_ip)) {
            return $ip;
        }

        $packed = inet_pton($ip);
        $packed_len = strlen($packed);

        if ($packed_len == 4) {
            $bits = Djebel_Plugin_Rate_Limit::CIDR_V4_BITS;
        } elseif ($packed_len == 16) {
            $bits = Djebel_Plugin_Rate_Limit::CIDR_V6_BITS;
        } else {
            return $ip;
        }

        $keep_bytes = intdiv($bits, 8);
        $prefix = substr($packed, 0, $keep_bytes);
        $subnet_key = bin2hex($prefix);

        return $subnet_key;
    }

    /**
     * The addresses never limited, such as a site's own servers: ips in the site's
     * ALLOWED_SECTION, addresses and CIDR ranges split on commas or spaces, then
     * FILTER_ALLOWED_IPS, where a plugin adds its own, each entry a string or an array. They come
     * back split, trimmed and without repeats or empty entries.
     * @return array
     */
    public function getAllowedIps()
    {
        $options_obj = Dj_App_Options::getInstance();
        $site_allowed = $options_obj->get(Djebel_Plugin_Rate_Limit::ALLOWED_SECTION, []);
        $site_ips = empty($site_allowed['ips']) ? '' : $site_allowed['ips'];
        $ip_entries = [ $site_ips, ];
        $filtered_entries = Dj_App_Hooks::applyFilter(Djebel_Plugin_Rate_Limit::FILTER_ALLOWED_IPS, $ip_entries);
        $allowed_ips = Dj_App_String_Util::splitOnSeparators($filtered_entries);

        return $allowed_ips;
    }

    /**
     * Whether an address is one of the entries: the address itself, or inside a CIDR range of its
     * own family, IPv4 or IPv6. An entry that does not parse, or a mask outside its family's bits,
     * matches nothing, so a mistyped entry leaves its address limited.
     * @param string $ip
     * @param array $entries addresses and CIDR ranges, as getAllowedIps() returns them
     * @return bool
     */
    public function isIpListed($ip, $entries = [])
    {
        if (empty($ip) || empty($entries)) {
            return false;
        }

        $valid_ip = filter_var($ip, FILTER_VALIDATE_IP);

        if (empty($valid_ip)) {
            return false;
        }

        $packed_ip = inet_pton($ip);
        $family_bits = strlen($packed_ip) * 8;

        foreach ($entries as $entry) {
            $slash_pos = strpos($entry, '/');

            if ($slash_pos === false) {
                $network = $entry;
                $mask_bits = $family_bits;
            } else {
                $network = substr($entry, 0, $slash_pos);
                $mask_digits = substr($entry, $slash_pos + 1);

                if (!ctype_digit($mask_digits)) {
                    continue;
                }

                $mask_bits = (int) $mask_digits;
            }

            $valid_network = filter_var($network, FILTER_VALIDATE_IP);

            if (empty($valid_network) || $mask_bits > $family_bits) {
                continue;
            }

            $packed_network = inet_pton($network);

            if (strlen($packed_network) != strlen($packed_ip)) {
                continue;
            }

            // Whole bytes first, then the bits left over in the next byte. strncmp() compares the
            // packed bytes as bytes, where == could read two digit-like strings as numbers.
            $whole_bytes = intdiv($mask_bits, 8);
            $left_bits = $mask_bits % 8;

            if (strncmp($packed_ip, $packed_network, $whole_bytes) != 0) {
                continue;
            }

            if ($left_bits == 0) {
                return true;
            }

            $byte_mask = (0xFF << (8 - $left_bits)) & 0xFF;
            $ip_byte = ord($packed_ip[$whole_bytes]);
            $network_byte = ord($packed_network[$whole_bytes]);

            if (($ip_byte & $byte_mask) == ($network_byte & $byte_mask)) {
                return true;
            }
        }

        return false;
    }
}
