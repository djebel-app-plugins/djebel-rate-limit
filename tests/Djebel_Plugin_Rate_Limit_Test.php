<?php

use PHPUnit\Framework\TestCase;

/**
 * Tests for the Djebel_Plugin_Rate_Limit class: the smart defaults its ini ships, the rules
 * filter, and the counters it keeps in djebel's cache.
 */
class Djebel_Plugin_Rate_Limit_Test extends TestCase
{
    // The start of a window, so no test straddles a window's end.
    const NOW = 1795442400;

    // The window and the subnet multiplier the defaults section of the shipped ini sets.
    const DEFAULT_WINDOW_SECONDS = 3600;
    const DEFAULT_SUBNET_MAX_REQUESTS_MULTIPLIER = 8;

    // A plugin ships no test bootstrap, so its tests name their own data dir.
    const TEST_DATA_DIR = __DIR__ . '/data';

    protected function tearDown(): void
    {
        $cache_params = [ 'plugin' => Djebel_Plugin_Rate_Limit::CACHE_PLUGIN, ];
        $is_cleared = Dj_App_Cache::removeAll($cache_params);

        $this->assertTrue($is_cleared, 'the counters were cleared');
    }

    /**
     * The listener the counting tests register: an exact users/auth rule that counts failures only,
     * with a budget of two.
     * @param array $rules
     * @param array $ctx
     * @return array
     */
    public function filterRulesAddExactAuth($rules, $ctx = [])
    {
        $new_rules = $rules;
        $new_rules['users_auth'] = [ 'pattern' => 'users/auth', 'max_requests' => 2, 'count_successes' => 0, 'over_limit_fake_success' => 1, ];

        return $new_rules;
    }

    /**
     * The listener that switches the sign_in rule off.
     * @param array $rules
     * @param array $ctx
     * @return array
     */
    public function filterRulesSwitchSignInOff($rules, $ctx = [])
    {
        $new_rules = $rules;
        $new_rules['sign_in']['max_requests'] = 0;

        return $new_rules;
    }

    /**
     * The listener that adds a rule for actions that start with "add" and one for actions that start
     * with "list", the way a site would.
     * @param array $rules
     * @param array $ctx
     * @return array
     */
    public function filterRulesAddWritesReads($rules, $ctx = [])
    {
        $new_rules = $rules;
        $new_rules['writes'] = [ 'pattern' => '*/add*', 'max_requests' => 600, ];
        $new_rules['reads'] = [ 'pattern' => '*/list*', 'max_requests' => 2400, ];

        return $new_rules;
    }

    /**
     * The listener that changes the defaults every rule starts from: a ten-minute window.
     * @param array $defaults
     * @param array $ctx
     * @return array
     */
    public function filterDefaultsTenMinutes($defaults, $ctx = [])
    {
        $new_defaults = $defaults;
        $new_defaults['window_seconds'] = 600;

        return $new_defaults;
    }

    /**
     * Switches djebel's headless mode for a test, the way djebel's own tests do, and hands back the
     * value it replaced, false when there was none, so the test can put it back.
     * @param string|null $headless_word an on/off word, or null to remove the setting
     * @return string|false
     */
    public function switchHeadless($headless_word)
    {
        $previous_word = getenv('DJEBEL_APP_CORE_HEADLESS');
        Dj_App_Env::set('DJEBEL_APP_CORE_HEADLESS', $headless_word);

        // Clears the value djebel remembered, so the next read takes the one just set.
        $cfg_attribs = [ 'override' => 1, ];
        Dj_App_Config::cfg('app.core.headless', '', $cfg_attribs);

        return $previous_word;
    }

    /**
     * The listener that adds a rule with only a pattern and a budget, the way an app adds one.
     * @param array $rules
     * @param array $ctx
     * @return array
     */
    public function filterRulesAddBareRule($rules, $ctx = [])
    {
        $new_rules = $rules;
        $new_rules['web_send'] = [ 'pattern' => 'web/send', 'max_requests' => 10, ];

        return $new_rules;
    }

    /**
     * The listener that adds rules the way a careless app might write them: values as strings, a
     * window that cannot roll, one rule with no pattern and one with no budget.
     * @param array $rules
     * @param array $ctx
     * @return array
     */
    public function filterRulesAddLooselySpelled($rules, $ctx = [])
    {
        $new_rules = $rules;
        $new_rules['loose'] = [ 'pattern' => 'reports/export', 'max_requests' => '5', 'over_limit_fake_success' => 'yes', 'count_successes' => 'off', ];
        $new_rules['bad_window'] = [ 'pattern' => 'reports/import', 'max_requests' => 5, 'window_seconds' => '-1', ];
        $new_rules['no_pattern'] = [ 'max_requests' => 5, ];
        $new_rules['no_budget'] = [ 'pattern' => 'reports/*', ];

        return $new_rules;
    }

    /**
     * The listener for the guard's tests: an exact users/auth rule with a budget of two that answers
     * with an error, not a fake success.
     * @param array $rules
     * @param array $ctx
     * @return array
     */
    public function filterRulesAddExactAuthErrors($rules, $ctx = [])
    {
        $new_rules = $rules;
        $new_rules['users_auth'] = [ 'pattern' => 'users/auth', 'max_requests' => 2, 'count_successes' => 0, ];

        return $new_rules;
    }

    /**
     * The listener for a site that tells a caller about the limit: the exact users/auth rule with a
     * budget of two that answers with an error naming the limit.
     * @param array $rules
     * @param array $ctx
     * @return array
     */
    public function filterRulesAddExactAuthReveal($rules, $ctx = [])
    {
        $new_rules = $rules;
        $new_rules['users_auth'] = [ 'pattern' => 'users/auth', 'max_requests' => 2, 'count_successes' => 0, 'over_limit_reveal' => 1, ];

        return $new_rules;
    }

    /**
     * The listener for a dry run on one rule: the exact users/auth rule, watched only.
     * @param array $rules
     * @param array $ctx
     * @return array
     */
    public function filterRulesAddExactAuthDryRun($rules, $ctx = [])
    {
        $new_rules = $rules;
        $new_rules['users_auth'] = [ 'pattern' => 'users/auth', 'max_requests' => 2, 'count_successes' => 0, 'dry_run' => 1, ];

        return $new_rules;
    }

    /**
     * The params a site would hand the guard for a sign-in: users/auth from one address, at NOW.
     * @param array $req_params
     * @param array $ctx
     * @return array
     */
    public function filterRequestParamsAuth($req_params, $ctx = [])
    {
        $new_params = $req_params;
        $new_params['module'] = 'users';
        $new_params['action'] = 'auth';
        $new_params['ip'] = '203.0.113.50';
        $new_params['now'] = self::NOW;

        return $new_params;
    }

    /**
     * The params a site hands back for a request it leaves alone, such as a test request.
     * @param array $req_params
     * @param array $ctx
     * @return array
     */
    public function filterRequestParamsNoRoute($req_params, $ctx = [])
    {
        $new_params = $req_params;
        $new_params['module'] = '';
        $new_params['action'] = '';

        return $new_params;
    }

    /**
     * The answer a site with its own format would give: its own code, and HTTP 200.
     * @param array $answer
     * @param array $ctx
     * @return array
     */
    public function filterOverLimitAnswerOwnFormat($answer, $ctx = [])
    {
        $new_answer = $answer;
        $new_answer['res_obj']->code('site.busy');
        $new_answer['http_code'] = 200;

        return $new_answer;
    }

    public static $blocked_log = [];

    public function recordBlocked($ctx = [])
    {
        self::$blocked_log[] = $ctx;
    }

    public static $answer_log = [];

    public function recordOverLimitAnswer($answer, $ctx = [])
    {
        self::$answer_log[] = $answer;

        return $answer;
    }

    /**
     * The listener that sets a rule's own HTTP code, and one outside the error range.
     * @param array $rules
     * @param array $ctx
     * @return array
     */
    public function filterRulesAddOwnHttpCodes($rules, $ctx = [])
    {
        $new_rules = $rules;
        $new_rules['not_found'] = [ 'pattern' => 'hidden/*', 'max_requests' => 5, 'over_limit_http_code' => 404, ];
        $new_rules['not_an_error'] = [ 'pattern' => 'odd/*', 'max_requests' => 5, 'over_limit_http_code' => 200, ];

        return $new_rules;
    }

    public function interceptAppExit($ctx = [])
    {
        throw new Dj_App_Exception('app_exit_intercepted');
    }

    /**
     * Records two failed requests, the budget the exact users/auth rule allows.
     * @param array $params
     * @return array the two count results
     */
    public function countTwoFailures($params)
    {
        $rate_limit_obj = Djebel_Plugin_Rate_Limit::getInstance();
        $fail_params = $params;
        $fail_params['is_success'] = false;

        $first_res_obj = $rate_limit_obj->count($fail_params);
        $second_res_obj = $rate_limit_obj->count($fail_params);
        $count_results = [ $first_res_obj, $second_res_obj, ];

        return $count_results;
    }

    /**
     * Pins the rules the ini ships: a sign-in rule for any module's auth or login, and one rule for
     * every other route, so no route goes without a budget and no app's route has one of its own.
     */
    public function testFindRuleUsesTheShippedRules()
    {
        $rate_limit_obj = Djebel_Plugin_Rate_Limit::getInstance();

        $auth_rule = $rate_limit_obj->findRule('users/auth');
        $this->assertSame('sign_in', $auth_rule['name']);

        $login_rule = $rate_limit_obj->findRule('account/login');
        $this->assertSame('sign_in', $login_rule['name']);

        $delete_rule = $rate_limit_obj->findRule('users/delete');
        $this->assertSame('any', $delete_rule['name']);

        $other_rule = $rate_limit_obj->findRule('pub/something');
        $this->assertSame('any', $other_rule['name']);
    }

    /**
     * Pins a route handed in another case or spelling falling under the same rule, so a caller
     * hands findRule() a route as it has it and never normalizes it first.
     */
    public function testFindRuleTakesARouteInAnySpelling()
    {
        $rate_limit_obj = Djebel_Plugin_Rate_Limit::getInstance();

        $upper_rule_rec = $rate_limit_obj->findRule('Users/Auth');
        $this->assertSame('sign_in', $upper_rule_rec['name']);

        $dash_rule_rec = $rate_limit_obj->findRule('account/log-in');
        $this->assertSame('sign_in', $dash_rule_rec['name']);
    }

    /**
     * Pins a sub-module named like a write keeping its action's rule: the one slash sits before the
     * action, so users.addaddresses/list falls under a rule for lists, not one for adds.
     */
    public function testFindRuleKeepsTheActionsRuleUnderASubModule()
    {
        $rate_limit_obj = Djebel_Plugin_Rate_Limit::getInstance();
        $route_params = [ 'module' => 'users', 'sub_module' => 'add_addresses', 'action' => 'list', ];
        Dj_App_Hooks::addFilter(Djebel_Plugin_Rate_Limit::FILTER_RULES, [ $this, 'filterRulesAddWritesReads' ]);

        try {
            $route = $rate_limit_obj->buildRoute($route_params);
            $rule = $rate_limit_obj->findRule($route);
        } finally {
            $is_removed = Dj_App_Hooks::removeFilter(Djebel_Plugin_Rate_Limit::FILTER_RULES, [ $this, 'filterRulesAddWritesReads' ]);
        }

        $this->assertSame('users.addaddresses/list', $route);
        $this->assertSame('reads', $rule['name']);
        $this->assertTrue($is_removed, 'the test listener came off');
    }

    /**
     * Pins case, underscores and dashes being ignored, so one action spelled three ways is one route
     * and spends one budget.
     */
    public function testBuildRouteIgnoresCaseUnderscoresDashes()
    {
        $rate_limit_obj = Djebel_Plugin_Rate_Limit::getInstance();

        $camel_params = [ 'module' => 'Users', 'action' => 'resetPassword', ];
        $camel_route = $rate_limit_obj->buildRoute($camel_params);
        $this->assertSame('users/resetpassword', $camel_route);

        $snake_params = [ 'module' => 'users', 'action' => 'reset_password', ];
        $snake_route = $rate_limit_obj->buildRoute($snake_params);
        $this->assertSame($camel_route, $snake_route);

        $dash_params = [ 'module' => 'users', 'action' => 'reset-password', ];
        $dash_route = $rate_limit_obj->buildRoute($dash_params);
        $this->assertSame($camel_route, $dash_route);
    }

    /**
     * Pins getRules() handing a rule back ready to use: the ini's strings become ints and booleans,
     * the defaults section fills what the rule leaves out, and a value the rule sets beats the
     * default (sign_in counts no successes, while the defaults count them).
     */
    public function testGetRulesHandsTheDefaultsBackTyped()
    {
        $rate_limit_obj = Djebel_Plugin_Rate_Limit::getInstance();
        $rules = $rate_limit_obj->getRules();

        $expected_sign_in = [
            'pattern' => '*/auth|*/login',
            'max_requests' => 20,
            'window_seconds' => self::DEFAULT_WINDOW_SECONDS,
            'subnet_max_requests_multiplier' => self::DEFAULT_SUBNET_MAX_REQUESTS_MULTIPLIER,
            'count_successes' => false,
            'over_limit_fake_success' => true,
            'over_limit_reveal' => false,
            'over_limit_http_code' => 503,
            'dry_run' => false,
        ];

        $this->assertSame($expected_sign_in, $rules['sign_in']);
        $this->assertTrue($rules['any']['count_successes'], 'a rule that sets nothing takes the default');
        $this->assertSame([ 'sign_in', 'any', ], array_keys($rules));
    }

    /**
     * Pins a plugin changing the defaults every rule starts from through the defaults filter, so it
     * need not touch each rule.
     */
    public function testGetRulesTakesTheDefaultsFilter()
    {
        $rate_limit_obj = Djebel_Plugin_Rate_Limit::getInstance();
        Dj_App_Hooks::addFilter(Djebel_Plugin_Rate_Limit::FILTER_DEFAULTS, [ $this, 'filterDefaultsTenMinutes' ]);

        try {
            $rules = $rate_limit_obj->getRules();
        } finally {
            $is_removed = Dj_App_Hooks::removeFilter(Djebel_Plugin_Rate_Limit::FILTER_DEFAULTS, [ $this, 'filterDefaultsTenMinutes' ]);
        }

        $this->assertSame(600, $rules['sign_in']['window_seconds']);
        $this->assertSame(600, $rules['any']['window_seconds']);
        $this->assertTrue($is_removed, 'the test listener came off');
    }

    /**
     * Pins the fallback for an unreadable file holding exactly the shipped defaults section, so the
     * app's own rules limit the same way with or without the file.
     */
    public function testFallbackDefaultsMatchTheShippedFile()
    {
        $plugin_dir = dirname(__DIR__);
        $rules_file = $plugin_dir . '/' . Djebel_Plugin_Rate_Limit::DEFAULT_RULES_FILE;
        $parsed_sections = parse_ini_file($rules_file, true, INI_SCANNER_RAW);

        $this->assertNotEmpty($parsed_sections, 'the shipped defaults file parses');
        $this->assertEquals($parsed_sections[Djebel_Plugin_Rate_Limit::DEFAULTS_SECTION], Djebel_Plugin_Rate_Limit::FALLBACK_DEFAULTS);
    }

    /**
     * Pins a rules file that is missing, or read and holding nothing, leaving only the filter's
     * rules, each still limiting with FALLBACK_DEFAULTS filling in what it leaves out, and none of
     * the shipped rules.
     */
    public function testGetRulesWithAnUnusableFileKeepsTheFiltersRulesOnTheFallbackDefaults()
    {
        $rate_limit_obj = Djebel_Plugin_Rate_Limit::getInstance();
        $rules_files = [ self::TEST_DATA_DIR . '/no_such_rules.ini', self::TEST_DATA_DIR . '/empty_rules.ini', ];
        $rules_by_file = [];

        Dj_App_Hooks::addFilter(Djebel_Plugin_Rate_Limit::FILTER_RULES, [ $this, 'filterRulesAddExactAuthErrors' ]);

        try {
            foreach ($rules_files as $rules_file) {
                $rules_ctx = [ 'rules_file' => $rules_file, ];
                $rules_by_file[$rules_file] = $rate_limit_obj->getRules($rules_ctx);
            }
        } finally {
            $is_removed = Dj_App_Hooks::removeFilter(Djebel_Plugin_Rate_Limit::FILTER_RULES, [ $this, 'filterRulesAddExactAuthErrors' ]);
        }

        $this->assertTrue($is_removed);
        $this->assertFileDoesNotExist($rules_files[0]);
        $this->assertFileExists($rules_files[1]);

        foreach ($rules_by_file as $rules_file => $rules) {
            $this->assertSame([ 'users_auth', ], array_keys($rules), $rules_file);
            $this->assertSame(2, $rules['users_auth']['max_requests']);
            $this->assertSame(Djebel_Plugin_Rate_Limit::FALLBACK_DEFAULTS['window_seconds'], $rules['users_auth']['window_seconds']);
            $this->assertSame(Djebel_Plugin_Rate_Limit::FALLBACK_DEFAULTS['subnet_max_requests_multiplier'], $rules['users_auth']['subnet_max_requests_multiplier']);
        }
    }

    /**
     * Pins a rules section's dotted keys grouping into rules by the part before the first dot, and
     * a key without a dot, or one that starts with it, naming no rule.
     */
    public function testGroupRuleFieldsGroupsDottedKeysIntoRules()
    {
        $rate_limit_obj = Djebel_Plugin_Rate_Limit::getInstance();

        $rule_fields = [
            'sign_in.pattern' => '*/auth|*/login',
            'sign_in.max_requests' => '20',
            'any.pattern' => '*',
            'loose' => 'no field',
            '.pattern' => 'no rule',
        ];

        $rules = $rate_limit_obj->groupRuleFields($rule_fields);

        $expected_rules = [
            'sign_in' => [ 'pattern' => '*/auth|*/login', 'max_requests' => '20', ],
            'any' => [ 'pattern' => '*', ],
        ];

        $this->assertSame($expected_rules, $rules);
    }

    /**
     * Pins a site's own rules coming from its options, in the defaults file's layout: a new rule is
     * added, a shipped rule changes only the field it sets, a max_requests of 0 switches one off,
     * and the site's defaults reach every rule. The options are put back afterwards.
     */
    public function testGetRulesTakesTheSitesRulesFromItsOptions()
    {
        $rate_limit_obj = Djebel_Plugin_Rate_Limit::getInstance();
        $options_obj = Dj_App_Options::getInstance();
        $original_options = $options_obj->load();

        // The shape djebel's parser makes of the two sections: the dotted keys stay whole.
        $site_options = [
            'plugins' => [
                'djebel_rate_limit' => [
                    'defaults' => [ 'window_seconds' => '600', ],
                    'rules' => [
                        'users_delete.pattern' => 'users/delete',
                        'users_delete.max_requests' => '10',
                        'users_delete.count_successes' => '0',
                        'sign_in.max_requests' => '5',
                        'any.max_requests' => '0',
                    ],
                ],
            ],
        ];

        try {
            $options_obj->setData($site_options);
            $rules = $rate_limit_obj->getRules();
        } finally {
            $options_obj->setData($original_options);
        }

        $this->assertSame('users/delete', $rules['users_delete']['pattern']);
        $this->assertSame(10, $rules['users_delete']['max_requests']);
        $this->assertSame(600, $rules['users_delete']['window_seconds']);
        $this->assertFalse($rules['users_delete']['count_successes']);

        $this->assertSame(5, $rules['sign_in']['max_requests']);
        $this->assertSame('*/auth|*/login', $rules['sign_in']['pattern']);
        $this->assertTrue($rules['sign_in']['over_limit_fake_success']);

        $this->assertArrayNotHasKey('any', $rules);
        $this->assertSame(600, $rules['sign_in']['window_seconds']);
    }

    /**
     * Pins an app's rule needing only a pattern and a budget: everything else comes from the
     * defaults section.
     */
    public function testGetRulesFillsAListenersRuleFromTheDefaults()
    {
        $rate_limit_obj = Djebel_Plugin_Rate_Limit::getInstance();
        Dj_App_Hooks::addFilter(Djebel_Plugin_Rate_Limit::FILTER_RULES, [ $this, 'filterRulesAddBareRule' ]);

        try {
            $rules = $rate_limit_obj->getRules();
        } finally {
            $is_removed = Dj_App_Hooks::removeFilter(Djebel_Plugin_Rate_Limit::FILTER_RULES, [ $this, 'filterRulesAddBareRule' ]);
        }

        $expected_web_send = [
            'pattern' => 'web/send',
            'max_requests' => 10,
            'window_seconds' => self::DEFAULT_WINDOW_SECONDS,
            'subnet_max_requests_multiplier' => self::DEFAULT_SUBNET_MAX_REQUESTS_MULTIPLIER,
            'count_successes' => true,
            'over_limit_fake_success' => false,
            'over_limit_reveal' => false,
            'over_limit_http_code' => 503,
            'dry_run' => false,
        ];

        $this->assertSame($expected_web_send, $rules['web_send']);
        $this->assertTrue($is_removed, 'the test listener came off');
    }

    /**
     * Pins a listener's rule getting the same treatment as the file's: strings are typed, and a rule
     * with a window that could not roll, no pattern or no budget is left out instead of matching
     * everything or nothing.
     */
    public function testGetRulesTypesAListenersRule()
    {
        $rate_limit_obj = Djebel_Plugin_Rate_Limit::getInstance();
        Dj_App_Hooks::addFilter(Djebel_Plugin_Rate_Limit::FILTER_RULES, [ $this, 'filterRulesAddLooselySpelled' ]);

        try {
            $rules = $rate_limit_obj->getRules();
        } finally {
            $is_removed = Dj_App_Hooks::removeFilter(Djebel_Plugin_Rate_Limit::FILTER_RULES, [ $this, 'filterRulesAddLooselySpelled' ]);
        }

        $expected_loose = [
            'pattern' => 'reports/export',
            'max_requests' => 5,
            'window_seconds' => self::DEFAULT_WINDOW_SECONDS,
            'subnet_max_requests_multiplier' => self::DEFAULT_SUBNET_MAX_REQUESTS_MULTIPLIER,
            'count_successes' => false,
            'over_limit_fake_success' => true,
            'over_limit_reveal' => false,
            'over_limit_http_code' => 503,
            'dry_run' => false,
        ];

        $this->assertSame($expected_loose, $rules['loose']);
        $this->assertArrayNotHasKey('bad_window', $rules);
        $this->assertArrayNotHasKey('no_pattern', $rules);
        $this->assertArrayNotHasKey('no_budget', $rules);
        $this->assertTrue($is_removed, 'the test listener came off');
    }

    /**
     * Pins a listener switching a rule off with a max_requests of 0: the routes it covered fall to
     * the next rule that matches.
     */
    public function testFindRuleSkipsARuleSwitchedOff()
    {
        $rate_limit_obj = Djebel_Plugin_Rate_Limit::getInstance();
        Dj_App_Hooks::addFilter(Djebel_Plugin_Rate_Limit::FILTER_RULES, [ $this, 'filterRulesSwitchSignInOff' ]);

        try {
            $rule = $rate_limit_obj->findRule('users/auth');
        } finally {
            $is_removed = Dj_App_Hooks::removeFilter(Djebel_Plugin_Rate_Limit::FILTER_RULES, [ $this, 'filterRulesSwitchSignInOff' ]);
        }

        $this->assertSame('any', $rule['name']);
        $this->assertTrue($is_removed, 'the test listener came off');
    }

    /**
     * Pins an exact rule winning over every wildcard rule that also matches the route.
     */
    public function testFindRulePrefersAnExactRule()
    {
        $rate_limit_obj = Djebel_Plugin_Rate_Limit::getInstance();
        Dj_App_Hooks::addFilter(Djebel_Plugin_Rate_Limit::FILTER_RULES, [ $this, 'filterRulesAddExactAuth' ]);

        try {
            $rule = $rate_limit_obj->findRule('users/auth');
        } finally {
            $is_removed = Dj_App_Hooks::removeFilter(Djebel_Plugin_Rate_Limit::FILTER_RULES, [ $this, 'filterRulesAddExactAuth' ]);
        }

        $this->assertSame('users_auth', $rule['name']);
        $this->assertSame(2, $rule['max_requests']);
        $this->assertTrue($is_removed, 'the test listener came off');
    }

    /**
     * Pins the budget closing on the caller's IP once its failures reach it, and only then.
     */
    public function testCheckIsOverOnceFailuresReachTheBudget()
    {
        $rate_limit_obj = Djebel_Plugin_Rate_Limit::getInstance();
        $auth_params = [ 'module' => 'users', 'action' => 'auth', 'ip' => '203.0.113.7', 'now' => self::NOW, ];
        Dj_App_Hooks::addFilter(Djebel_Plugin_Rate_Limit::FILTER_RULES, [ $this, 'filterRulesAddExactAuth' ]);

        try {
            $fresh_res_obj = $rate_limit_obj->check($auth_params);
            $count_results = $this->countTwoFailures($auth_params);
            $over_res_obj = $rate_limit_obj->check($auth_params);
        } finally {
            $is_removed = Dj_App_Hooks::removeFilter(Djebel_Plugin_Rate_Limit::FILTER_RULES, [ $this, 'filterRulesAddExactAuth' ]);
        }

        $this->assertTrue($fresh_res_obj->isSuccess());
        $this->assertFalse($fresh_res_obj->over_limit);
        $this->assertTrue($count_results[0]->counted);
        $this->assertTrue($count_results[1]->isSuccess());
        $this->assertTrue($over_res_obj->over_limit);
        $this->assertSame('ip', $over_res_obj->over_key);
        $this->assertSame('users_auth', $over_res_obj->rule['name']);
        $this->assertTrue($is_removed, 'the test listener came off');
    }

    /**
     * Pins a neighbour in the same /24 staying under: the subnet's budget is eight times the IP's,
     * so one noisy address does not lock out its network.
     */
    public function testCheckKeepsANeighbourInTheSubnetUnder()
    {
        $rate_limit_obj = Djebel_Plugin_Rate_Limit::getInstance();
        $auth_params = [ 'module' => 'users', 'action' => 'auth', 'ip' => '203.0.113.7', 'now' => self::NOW, ];
        $neighbour_params = $auth_params;
        $neighbour_params['ip'] = '203.0.113.99';
        Dj_App_Hooks::addFilter(Djebel_Plugin_Rate_Limit::FILTER_RULES, [ $this, 'filterRulesAddExactAuth' ]);

        try {
            $count_results = $this->countTwoFailures($auth_params);
            $neighbour_res_obj = $rate_limit_obj->check($neighbour_params);
        } finally {
            $is_removed = Dj_App_Hooks::removeFilter(Djebel_Plugin_Rate_Limit::FILTER_RULES, [ $this, 'filterRulesAddExactAuth' ]);
        }

        $this->assertTrue($count_results[1]->isSuccess());
        $this->assertFalse($neighbour_res_obj->over_limit);
        $this->assertTrue($is_removed, 'the test listener came off');
    }

    /**
     * Pins each window counting from nothing: the window's number is part of the counter's name.
     */
    public function testCheckStartsEachWindowFresh()
    {
        $rate_limit_obj = Djebel_Plugin_Rate_Limit::getInstance();
        $auth_params = [ 'module' => 'users', 'action' => 'auth', 'ip' => '203.0.113.7', 'now' => self::NOW, ];
        $next_window_params = $auth_params;
        $next_window_params['now'] = self::NOW + self::DEFAULT_WINDOW_SECONDS;
        Dj_App_Hooks::addFilter(Djebel_Plugin_Rate_Limit::FILTER_RULES, [ $this, 'filterRulesAddExactAuth' ]);

        try {
            $count_results = $this->countTwoFailures($auth_params);
            $next_window_res_obj = $rate_limit_obj->check($next_window_params);
        } finally {
            $is_removed = Dj_App_Hooks::removeFilter(Djebel_Plugin_Rate_Limit::FILTER_RULES, [ $this, 'filterRulesAddExactAuth' ]);
        }

        $this->assertTrue($count_results[1]->isSuccess());
        $this->assertFalse($next_window_res_obj->over_limit);
        $this->assertTrue($is_removed, 'the test listener came off');
    }

    /**
     * Pins a signed-in user's own counter: it closes for the user even with no IP given, so moving
     * between addresses does not reset an account's budget.
     */
    public function testCheckCountsASignedInUserOnItsOwn()
    {
        $rate_limit_obj = Djebel_Plugin_Rate_Limit::getInstance();
        $user_params = [ 'module' => 'users', 'action' => 'auth', 'user_id' => 42, 'now' => self::NOW, ];
        Dj_App_Hooks::addFilter(Djebel_Plugin_Rate_Limit::FILTER_RULES, [ $this, 'filterRulesAddExactAuth' ]);

        try {
            $count_results = $this->countTwoFailures($user_params);
            $over_res_obj = $rate_limit_obj->check($user_params);
        } finally {
            $is_removed = Dj_App_Hooks::removeFilter(Djebel_Plugin_Rate_Limit::FILTER_RULES, [ $this, 'filterRulesAddExactAuth' ]);
        }

        $this->assertTrue($count_results[1]->isSuccess());
        $this->assertTrue($over_res_obj->over_limit);
        $this->assertSame('user', $over_res_obj->over_key);
        $this->assertTrue($is_removed, 'the test listener came off');
    }

    /**
     * Pins a success on a failures-only rule spending nothing, so a person who signs in right is
     * never limited.
     */
    public function testCountSkipsASuccessOnAFailuresOnlyRule()
    {
        $rate_limit_obj = Djebel_Plugin_Rate_Limit::getInstance();
        $success_params = [ 'module' => 'users', 'action' => 'auth', 'ip' => '198.51.100.5', 'now' => self::NOW, 'is_success' => true, ];

        $count_res_obj = $rate_limit_obj->count($success_params);

        $this->assertTrue($count_res_obj->isSuccess());
        $this->assertFalse($count_res_obj->counted);
    }

    /**
     * Pins a request with no address and no user reported as not counted, since it has no counter
     * to spend, such as a script run on a command line.
     */
    public function testCountReportsNothingCountedWithoutAnAddressOrUser()
    {
        $rate_limit_obj = Djebel_Plugin_Rate_Limit::getInstance();
        $anonymous_params = [ 'module' => 'users', 'action' => 'auth', 'now' => self::NOW, 'is_success' => false, ];

        $count_res_obj = $rate_limit_obj->count($anonymous_params);

        $this->assertTrue($count_res_obj->isSuccess());
        $this->assertFalse($count_res_obj->counted);
    }

    /**
     * Pins a counted request landing in the cache under the key buildCounterKeys() names, one hit
     * per request, and the subnet's budget being the rule's multiplier times the IP's.
     */
    public function testCountStoresOneHitPerRequest()
    {
        $rate_limit_obj = Djebel_Plugin_Rate_Limit::getInstance();
        $list_params = [ 'module' => 'vehicles', 'action' => 'list', 'ip' => '198.51.100.6', 'now' => self::NOW, 'is_success' => true, ];

        $count_res_obj = $rate_limit_obj->count($list_params);
        $this->assertTrue($count_res_obj->counted);

        $key_params = $list_params;
        $key_params['rule'] = $rate_limit_obj->findRule('vehicles/list');
        $counter_keys = $rate_limit_obj->buildCounterKeys($key_params);
        $cache_params = [ 'plugin' => Djebel_Plugin_Rate_Limit::CACHE_PLUGIN, ];

        $stored_count = Dj_App_Cache::get($counter_keys['ip']['key'], $cache_params);
        $this->assertEquals(1, $stored_count);
        $this->assertSame(1200 * self::DEFAULT_SUBNET_MAX_REQUESTS_MULTIPLIER, $counter_keys['subnet']['max_requests']);
    }

    /**
     * Pins a dry run set in a site's defaults section reaching every rule, and one set in a rule
     * reaching that rule only.
     */
    public function testGetRulesTakesTheDryRunSiteWideOrPerRule()
    {
        $rate_limit_obj = Djebel_Plugin_Rate_Limit::getInstance();
        $options_obj = Dj_App_Options::getInstance();
        $original_options = $options_obj->load();

        $site_options = [
            'plugins' => [
                'djebel_rate_limit' => [
                    'defaults' => [ 'dry_run' => '1', ],
                ],
            ],
        ];

        try {
            $options_obj->setData($site_options);
            $site_wide_rules = $rate_limit_obj->getRules();
        } finally {
            $options_obj->setData($original_options);
        }

        Dj_App_Hooks::addFilter(Djebel_Plugin_Rate_Limit::FILTER_RULES, [ $this, 'filterRulesAddExactAuthDryRun' ]);

        try {
            $per_rule_rules = $rate_limit_obj->getRules();
        } finally {
            $is_removed = Dj_App_Hooks::removeFilter(Djebel_Plugin_Rate_Limit::FILTER_RULES, [ $this, 'filterRulesAddExactAuthDryRun' ]);
        }

        $this->assertTrue($site_wide_rules['sign_in']['dry_run']);
        $this->assertTrue($site_wide_rules['any']['dry_run']);
        $this->assertTrue($per_rule_rules['users_auth']['dry_run']);
        $this->assertFalse($per_rule_rules['sign_in']['dry_run'], 'a rule that sets none stays enforcing');
        $this->assertTrue($is_removed, 'the test listener came off');
    }

    /**
     * Pins the guard letting a request under its budget through and adding the listener that counts
     * it once the client has the response, and leaving a request without a route alone entirely.
     */
    public function testGuardRequestLetsARequestUnderItsBudgetThrough()
    {
        $rate_limit_obj = Djebel_Plugin_Rate_Limit::getInstance();
        Dj_App_Hooks::addFilter(Djebel_Plugin_Rate_Limit::FILTER_REQUEST_PARAMS, [ $this, 'filterRequestParamsAuth' ]);

        try {
            $under_goes_on = $rate_limit_obj->guardRequest();
            $is_count_added = Dj_App_Hooks::removeShutdownAction([ $rate_limit_obj, 'countRequest' ]);
        } finally {
            $is_auth_removed = Dj_App_Hooks::removeFilter(Djebel_Plugin_Rate_Limit::FILTER_REQUEST_PARAMS, [ $this, 'filterRequestParamsAuth' ]);
        }

        Dj_App_Hooks::addFilter(Djebel_Plugin_Rate_Limit::FILTER_REQUEST_PARAMS, [ $this, 'filterRequestParamsNoRoute' ]);

        try {
            $no_route_goes_on = $rate_limit_obj->guardRequest();
            $is_no_route_counted = Dj_App_Hooks::removeShutdownAction([ $rate_limit_obj, 'countRequest' ]);
        } finally {
            $is_none_removed = Dj_App_Hooks::removeFilter(Djebel_Plugin_Rate_Limit::FILTER_REQUEST_PARAMS, [ $this, 'filterRequestParamsNoRoute' ]);
        }

        $this->assertTrue($under_goes_on);
        $this->assertTrue($is_count_added, 'the request is counted after the response');
        $this->assertTrue($no_route_goes_on);
        $this->assertFalse($is_no_route_counted, 'a request without a route is not counted');
        $this->assertTrue($is_auth_removed);
        $this->assertTrue($is_none_removed);
    }

    /**
     * Pins a dry run over the budget: the block action fires with dry_run set, and the request goes
     * on and is counted.
     */
    public function testGuardRequestInADryRunFiresButLetsThrough()
    {
        $rate_limit_obj = Djebel_Plugin_Rate_Limit::getInstance();
        $auth_params = [ 'module' => 'users', 'action' => 'auth', 'ip' => '203.0.113.50', 'now' => self::NOW, ];
        self::$blocked_log = [];

        Dj_App_Hooks::addFilter(Djebel_Plugin_Rate_Limit::FILTER_RULES, [ $this, 'filterRulesAddExactAuthDryRun' ]);
        Dj_App_Hooks::addFilter(Djebel_Plugin_Rate_Limit::FILTER_REQUEST_PARAMS, [ $this, 'filterRequestParamsAuth' ]);
        Dj_App_Hooks::addAction(Djebel_Plugin_Rate_Limit::ACTION_BLOCKED, [ $this, 'recordBlocked' ]);

        try {
            $count_results = $this->countTwoFailures($auth_params);
            $goes_on = $rate_limit_obj->guardRequest();
            $is_count_added = Dj_App_Hooks::removeShutdownAction([ $rate_limit_obj, 'countRequest' ]);
        } finally {
            $is_rules_removed = Dj_App_Hooks::removeFilter(Djebel_Plugin_Rate_Limit::FILTER_RULES, [ $this, 'filterRulesAddExactAuthDryRun' ]);
            $is_params_removed = Dj_App_Hooks::removeFilter(Djebel_Plugin_Rate_Limit::FILTER_REQUEST_PARAMS, [ $this, 'filterRequestParamsAuth' ]);
            $is_blocked_removed = Dj_App_Hooks::removeAction(Djebel_Plugin_Rate_Limit::ACTION_BLOCKED, [ $this, 'recordBlocked' ]);
        }

        $this->assertTrue($count_results[1]->counted);
        $this->assertTrue($goes_on);
        $this->assertTrue($is_count_added);
        $this->assertCount(1, self::$blocked_log);
        $this->assertTrue(self::$blocked_log[0]['dry_run']);
        $this->assertSame('ip', self::$blocked_log[0]['over_key']);
        $this->assertTrue($is_rules_removed);
        $this->assertTrue($is_params_removed);
        $this->assertTrue($is_blocked_removed);
    }

    /**
     * Pins the guard answering a headless caller over its budget with as little as possible: a
     * JSON failure with no code, a plain message that names no limit but carries the request's
     * ref, HTTP 503 and no Retry-After, and no count for the request turned away.
     */
    public function testGuardRequestAnswersACallerOverItsBudget()
    {
        $answer = $this->guardOverTheBudget('filterRulesAddExactAuthErrors', '1');

        $this->assertSame('app_exit_intercepted', $answer['exit_msg']);
        $this->assertFalse($answer['decoded']['status']);
        $this->assertArrayNotHasKey('code', $answer['decoded'], 'the answer names no limit');
        $this->assertStringContainsString('(ref: ', $answer['decoded']['msg']);
        $this->assertStringNotContainsString('Too many', $answer['decoded']['msg']);
        $this->assertSame(503, $answer['answered']['http_code']);
        $this->assertEmpty($answer['answered']['headers'], 'no Retry-After tells the caller when to come back');
        $this->assertFalse($answer['is_count_added'], 'a request turned away is not counted');
    }

    /**
     * Pins one log line for a caller who keeps going, and is_first telling a listener which refusal
     * it was, also when a burst took the count past the budget before anything was turned away. After
     * an unblock, going over again is a first time again.
     */
    public function testGuardRequestLogsOnlyTheFirstRequestTurnedAway()
    {
        $rate_limit_obj = Djebel_Plugin_Rate_Limit::getInstance();
        $fail_params = [ 'module' => 'users', 'action' => 'auth', 'ip' => '203.0.113.50', 'now' => self::NOW, 'is_success' => false, ];
        $unblock_params = [ 'ip' => '203.0.113.50', 'now' => self::NOW, ];
        $test_log_file = tempnam(sys_get_temp_dir(), 'rate_limit_test_');
        $original_log_file = Dj_App_Log::file();
        self::$blocked_log = [];
        Dj_App_Hooks::addAction(Djebel_Plugin_Rate_Limit::ACTION_BLOCKED, [ $this, 'recordBlocked' ]);
        Dj_App_Hooks::addFilter(Djebel_Plugin_Rate_Limit::FILTER_RULES, [ $this, 'filterRulesAddExactAuthErrors' ]);

        try {
            $used_log_file = Dj_App_Log::file($test_log_file);

            // One more than the budget at the first refusal, and guardOverTheBudget() counts two before each.
            $count_res_obj = $rate_limit_obj->count($fail_params);
            $refusals = [];

            for ($i = 0; $i < 3; $i++) {
                $refusals[] = $this->guardOverTheBudget('filterRulesAddExactAuthErrors', '1');
            }

            $first_lines = file($test_log_file);

            // guardOverTheBudget() took the rule's listener away, and unblock() goes by the rules.
            Dj_App_Hooks::addFilter(Djebel_Plugin_Rate_Limit::FILTER_RULES, [ $this, 'filterRulesAddExactAuthErrors' ]);
            $unblock_res_obj = $rate_limit_obj->unblock($unblock_params);
            $refusals[] = $this->guardOverTheBudget('filterRulesAddExactAuthErrors', '1');
            $all_lines = file($test_log_file);
        } finally {
            $restored_log_file = Dj_App_Log::file($original_log_file);
            $is_blocked_removed = Dj_App_Hooks::removeAction(Djebel_Plugin_Rate_Limit::ACTION_BLOCKED, [ $this, 'recordBlocked' ]);
            $is_log_removed = unlink($test_log_file);
        }

        $exit_msgs = array_column($refusals, 'exit_msg');
        $counts = array_column(self::$blocked_log, 'count');
        $first_flags = array_column(self::$blocked_log, 'is_first');

        $this->assertSame($test_log_file, $used_log_file);
        $this->assertTrue($count_res_obj->counted);
        $this->assertSame(array_fill(0, 4, 'app_exit_intercepted'), $exit_msgs, 'each one is turned away');
        $this->assertSame([ 3, 5, 7, 2, ], $counts);
        $this->assertSame([ true, false, false, true, ], $first_flags);
        $this->assertCount(1, $first_lines, 'three were turned away, and one is logged');
        $this->assertStringContainsString('guardRequest', $first_lines[0]);
        $this->assertTrue($unblock_res_obj->isSuccess());
        $this->assertCount(2, $all_lines, 'the first one after the unblock is logged too');
        $this->assertSame($original_log_file, $restored_log_file);
        $this->assertTrue($is_blocked_removed);
        $this->assertTrue($is_log_removed);
    }

    /**
     * Pins a rule that asks for it telling the caller about the limit: the plugin's code, a
     * message naming it with the request's ref, and Retry-After.
     */
    public function testGuardRequestNamesTheLimitWhereTheRuleAsks()
    {
        $answer = $this->guardOverTheBudget('filterRulesAddExactAuthReveal', '1');

        $this->assertSame(Djebel_Plugin_Rate_Limit::CODE_OVER_LIMIT, $answer['decoded']['code']);
        $this->assertStringContainsString('Too many requests', $answer['decoded']['msg']);
        $this->assertStringContainsString('(ref: ', $answer['decoded']['msg']);
        $this->assertGreaterThan(0, $answer['answered']['headers']['Retry-After']);
    }

    /**
     * Pins a rule's own over_limit_http_code reaching the rule, and a code outside the error range
     * falling back to 503, since a 2xx would tell the caller the request went through.
     */
    public function testGetRulesTakesARulesOwnHttpCode()
    {
        $rate_limit_obj = Djebel_Plugin_Rate_Limit::getInstance();
        Dj_App_Hooks::addFilter(Djebel_Plugin_Rate_Limit::FILTER_RULES, [ $this, 'filterRulesAddOwnHttpCodes' ]);

        try {
            $rules = $rate_limit_obj->getRules();
        } finally {
            $is_removed = Dj_App_Hooks::removeFilter(Djebel_Plugin_Rate_Limit::FILTER_RULES, [ $this, 'filterRulesAddOwnHttpCodes' ]);
        }

        $this->assertSame(404, $rules['not_found']['over_limit_http_code']);
        $this->assertSame(503, $rules['not_an_error']['over_limit_http_code']);
        $this->assertSame(503, $rules['sign_in']['over_limit_http_code'], 'a rule that sets none takes 503');
        $this->assertTrue($is_removed);
    }

    /**
     * Pins a headless rule that asks for a fake success getting one, so a brute-force tool cannot
     * tell the block from a real answer.
     */
    public function testGuardRequestFakesASuccessWhereTheRuleAsks()
    {
        $answer = $this->guardOverTheBudget('filterRulesAddExactAuth', '1');

        $this->assertSame('app_exit_intercepted', $answer['exit_msg']);
        $this->assertTrue($answer['decoded']['status']);
        $this->assertArrayNotHasKey('code', $answer['decoded']);
    }

    /**
     * Pins a page site's caller over its budget getting a plain 503 page that names no limit,
     * carries the request's ref and sends no Retry-After, the way djebel answers a missing page,
     * even under a rule that asks for a fake success: a page has no answer to fake.
     */
    public function testGuardRequestAnswersAPageWithA503()
    {
        $answer = $this->guardOverTheBudget('filterRulesAddExactAuth', '0');

        $this->assertSame('app_exit_intercepted', $answer['exit_msg']);
        $this->assertSame(503, $answer['response_code']);
        $this->assertStringContainsString('Request failed', $answer['body']);
        $this->assertStringContainsString('(ref: ', $answer['body']);
        $this->assertStringNotContainsString('Too many', $answer['body']);
        $this->assertEmpty($answer['page_retry_after'], 'no Retry-After tells the caller when to come back');
        $this->assertFalse($answer['is_count_added']);
    }

    /**
     * Pins a site shaping the answer through the answer filter, the way a site with its own answer
     * format would.
     */
    public function testGuardRequestLetsASiteShapeTheAnswer()
    {
        Dj_App_Hooks::addFilter(Djebel_Plugin_Rate_Limit::FILTER_OVER_LIMIT_ANSWER, [ $this, 'filterOverLimitAnswerOwnFormat' ]);

        try {
            $answer = $this->guardOverTheBudget('filterRulesAddExactAuthErrors', '1');
        } finally {
            $is_removed = Dj_App_Hooks::removeFilter(Djebel_Plugin_Rate_Limit::FILTER_OVER_LIMIT_ANSWER, [ $this, 'filterOverLimitAnswerOwnFormat' ]);
        }

        $this->assertFalse($answer['decoded']['status']);
        $this->assertSame('site.busy', $answer['decoded']['code']);
        $this->assertTrue($is_removed);
    }

    /**
     * Puts the users/auth caller over a budget of two under the rule a listener sets, runs the guard
     * with djebel's exit intercepted, headless or not, and hands back what it answered. The request's
     * Result, its output guard and content, the headless setting and every listener this added are
     * put back afterwards.
     * @param string $rules_listener the name of the rules listener on this class
     * @param string $headless_word '1' for a headless request, '0' for a page
     * @param string $allowed_ips_listener the name of an allowed-ips listener on this class, '' for none
     * @return array exit_msg, body, decoded (the body as JSON), response_code, is_count_added,
     *               is_let_through (what the guard returned when it did not exit)
     */
    public function guardOverTheBudget($rules_listener, $headless_word, $allowed_ips_listener = '')
    {
        $rate_limit_obj = Djebel_Plugin_Rate_Limit::getInstance();
        $req_obj = Dj_App_Request::getInstance();
        $response_res_obj = $req_obj->getResult();
        $auth_params = [ 'module' => 'users', 'action' => 'auth', 'ip' => '203.0.113.50', 'now' => self::NOW, ];
        $exit_msg = '';
        $is_let_through = false;
        $is_allowed_ips_removed = true;

        self::$answer_log = [];

        Dj_App_Hooks::addFilter(Djebel_Plugin_Rate_Limit::FILTER_RULES, [ $this, $rules_listener ]);
        Dj_App_Hooks::addFilter(Djebel_Plugin_Rate_Limit::FILTER_REQUEST_PARAMS, [ $this, 'filterRequestParamsAuth' ]);
        Dj_App_Hooks::addFilter(Djebel_Plugin_Rate_Limit::FILTER_OVER_LIMIT_ANSWER, [ $this, 'recordOverLimitAnswer' ], 100);
        Dj_App_Hooks::addAction('app.exit', [ $this, 'interceptAppExit' ]);

        if (!empty($allowed_ips_listener)) {
            Dj_App_Hooks::addFilter(Djebel_Plugin_Rate_Limit::FILTER_ALLOWED_IPS, [ $this, $allowed_ips_listener ]);
        }

        $previous_headless_word = $this->switchHeadless($headless_word);
        ob_start();

        try {
            $count_results = $this->countTwoFailures($auth_params);
            $is_let_through = $rate_limit_obj->guardRequest();
        } catch (Dj_App_Exception $e) {
            $exit_msg = $e->getMessage();
        } finally {
            $body = ob_get_clean();
            $response_code = $req_obj->getResponseCode();
            $response_headers = $req_obj->getHeaders();
            $is_count_added = Dj_App_Hooks::removeShutdownAction([ $rate_limit_obj, 'countRequest' ]);
            $response_res_obj->status(true);
            $req_obj->resetContentOutput();
            $req_obj->clearContent();
            $req_obj->removeHeader('Retry-After');
            $restore_headless_word = $previous_headless_word === false ? null : $previous_headless_word;
            $this->switchHeadless($restore_headless_word);
            $is_exit_removed = Dj_App_Hooks::removeAction('app.exit', [ $this, 'interceptAppExit' ]);
            $is_answer_removed = Dj_App_Hooks::removeFilter(Djebel_Plugin_Rate_Limit::FILTER_OVER_LIMIT_ANSWER, [ $this, 'recordOverLimitAnswer' ], 100);
            $is_params_removed = Dj_App_Hooks::removeFilter(Djebel_Plugin_Rate_Limit::FILTER_REQUEST_PARAMS, [ $this, 'filterRequestParamsAuth' ]);
            $is_rules_removed = Dj_App_Hooks::removeFilter(Djebel_Plugin_Rate_Limit::FILTER_RULES, [ $this, $rules_listener ]);

            if (!empty($allowed_ips_listener)) {
                $is_allowed_ips_removed = Dj_App_Hooks::removeFilter(Djebel_Plugin_Rate_Limit::FILTER_ALLOWED_IPS, [ $this, $allowed_ips_listener ]);
            }
        }

        $this->assertTrue($count_results[1]->counted, 'the caller reached its budget');
        $this->assertTrue($is_exit_removed);
        $this->assertTrue($is_answer_removed);
        $this->assertTrue($is_params_removed);
        $this->assertTrue($is_rules_removed);
        $this->assertTrue($is_allowed_ips_removed);

        $decoded = Dj_App_String_Util::jsonDecode($body);
        $answered = empty(self::$answer_log) ? [] : self::$answer_log[0];
        $page_retry_after = empty($response_headers['Retry-After']) ? 0 : $response_headers['Retry-After'];

        $answer = [
            'exit_msg' => $exit_msg,
            'body' => $body,
            'decoded' => $decoded,
            'answered' => $answered,
            'response_code' => $response_code,
            'page_retry_after' => $page_retry_after,
            'is_count_added' => $is_count_added,
            'is_let_through' => $is_let_through,
        ];

        return $answer;
    }

    /**
     * The listener that allows the guard tests' caller, 203.0.113.50, by its /24, the way a site
     * allows its own servers' range.
     * @param array $ip_entries
     * @param array $ctx
     * @return array
     */
    public function filterAllowedIpsAuthCaller($ip_entries, $ctx = [])
    {
        $new_entries = $ip_entries;
        $new_entries[] = '203.0.113.0/24';

        return $new_entries;
    }

    /**
     * The listener that adds two addresses as a list, one of them already in the site's options.
     * @param array $ip_entries
     * @param array $ctx
     * @return array
     */
    public function filterAllowedIpsAddList($ip_entries, $ctx = [])
    {
        $new_entries = $ip_entries;
        $new_entries[] = [ '198.51.100.1', '192.0.2.7', ];

        return $new_entries;
    }

    /**
     * Pins an allowed address let through over its budget, and neither checked nor counted.
     */
    public function testGuardRequestLetsAnAllowedAddressThroughUncounted()
    {
        $answer = $this->guardOverTheBudget('filterRulesAddExactAuthErrors', '1', 'filterAllowedIpsAuthCaller');

        $this->assertEmpty($answer['exit_msg'], 'the request is not answered');
        $this->assertTrue($answer['is_let_through']);
        $this->assertFalse($answer['is_count_added'], 'an allowed address is not counted');
    }

    /**
     * Pins the allowed addresses read from the site's options and then the filter, which keeps
     * the site's entries: split on commas and spaces, trimmed and without repeats. The options are
     * put back afterwards.
     */
    public function testGetAllowedIpsTakesTheSitesListAndTheFilter()
    {
        $rate_limit_obj = Djebel_Plugin_Rate_Limit::getInstance();
        $options_obj = Dj_App_Options::getInstance();
        $original_options = $options_obj->load();

        $site_options = [
            'plugins' => [
                'djebel_rate_limit' => [
                    'allowed' => [ 'ips' => ' 10.0.0.0/8, 192.0.2.7 ,,10.0.0.0/8', ],
                ],
            ],
        ];

        Dj_App_Hooks::addFilter(Djebel_Plugin_Rate_Limit::FILTER_ALLOWED_IPS, [ $this, 'filterAllowedIpsAddList' ]);

        try {
            $options_obj->setData($site_options);
            $allowed_ips = $rate_limit_obj->getAllowedIps();
        } finally {
            $options_obj->setData($original_options);
            $is_removed = Dj_App_Hooks::removeFilter(Djebel_Plugin_Rate_Limit::FILTER_ALLOWED_IPS, [ $this, 'filterAllowedIpsAddList' ]);
        }

        $this->assertTrue($is_removed);
        $this->assertSame([ '10.0.0.0/8', '192.0.2.7', '198.51.100.1', ], $allowed_ips);
    }

    /**
     * Pins the matching: a bare address only itself, a range its whole network in either family,
     * a range of the other family never, a mask that is not whole bytes to the bit, and a malformed
     * entry or address nothing.
     */
    public function testIsIpListedMatchesAddressesAndRanges()
    {
        $rate_limit_obj = Djebel_Plugin_Rate_Limit::getInstance();
        $entries = [ '192.0.2.7', '10.0.0.0/8', '2001:db8:abcd::/48', '198.51.100.0/25', 'not-an-ip', '203.0.113.0/x', '203.0.113.0/33', ];

        $expected_matches = [
            '192.0.2.7' => true,
            '192.0.2.8' => false,
            '10.200.3.4' => true,
            '11.0.0.1' => false,
            '2001:db8:abcd:12::1' => true,
            '2001:db8:abce::1' => false,
            '::ffff:10.0.0.1' => false,
            '198.51.100.127' => true,
            '198.51.100.128' => false,
            '203.0.113.9' => false,
            'not-an-ip' => false,
            '' => false,
        ];

        foreach ($expected_matches as $ip => $expected_match) {
            $is_listed = $rate_limit_obj->isIpListed($ip, $entries);

            $this->assertSame($expected_match, $is_listed, $ip);
        }

        $no_entries_match = $rate_limit_obj->isIpListed('192.0.2.7');

        $this->assertFalse($no_entries_match, 'an empty list matches nothing');
    }

    /**
     * Pins the count after the response taking the request's outcome from the Result the shutdown
     * phase hands it: a failure counts on a failures-only rule, a success does not.
     */
    public function testCountRequestTakesTheOutcomeFromTheResult()
    {
        $rate_limit_obj = Djebel_Plugin_Rate_Limit::getInstance();
        $auth_params = [ 'module' => 'users', 'action' => 'auth', 'ip' => '203.0.113.50', 'now' => self::NOW, ];
        $success_ctx = [ 'res_obj' => new Dj_App_Result(true), ];
        $failure_ctx = [ 'res_obj' => new Dj_App_Result(false), ];

        Dj_App_Hooks::addFilter(Djebel_Plugin_Rate_Limit::FILTER_RULES, [ $this, 'filterRulesAddExactAuth' ]);
        Dj_App_Hooks::addFilter(Djebel_Plugin_Rate_Limit::FILTER_REQUEST_PARAMS, [ $this, 'filterRequestParamsAuth' ]);

        try {
            $success_count_obj = $rate_limit_obj->countRequest($success_ctx);
            $first_failure_obj = $rate_limit_obj->countRequest($failure_ctx);
            $second_failure_obj = $rate_limit_obj->countRequest($failure_ctx);
            $check_res_obj = $rate_limit_obj->check($auth_params);
        } finally {
            $is_params_removed = Dj_App_Hooks::removeFilter(Djebel_Plugin_Rate_Limit::FILTER_REQUEST_PARAMS, [ $this, 'filterRequestParamsAuth' ]);
            $is_rules_removed = Dj_App_Hooks::removeFilter(Djebel_Plugin_Rate_Limit::FILTER_RULES, [ $this, 'filterRulesAddExactAuth' ]);
        }

        $this->assertFalse($success_count_obj->counted, 'a success on a failures-only rule is not counted');
        $this->assertTrue($first_failure_obj->counted);
        $this->assertTrue($second_failure_obj->counted);
        $this->assertTrue($check_res_obj->over_limit, 'two failures reached the budget of two');
        $this->assertTrue($is_params_removed);
        $this->assertTrue($is_rules_removed);
    }

    /**
     * Pins unblock() giving an IP its budget back under every rule, and a user theirs under one, and
     * asking for a caller. cleared_count counts only the counters that were there: unblock() once
     * counted every key it tried, so a caller never limited showed counters cleared.
     */
    public function testUnblockGivesACallerItsBudgetBack()
    {
        $rate_limit_obj = Djebel_Plugin_Rate_Limit::getInstance();
        $ip_params = [ 'module' => 'users', 'action' => 'auth', 'ip' => '203.0.113.50', 'now' => self::NOW, ];
        $user_params = [ 'module' => 'users', 'action' => 'auth', 'user_id' => 42, 'now' => self::NOW, ];
        $ip_unblock_params = [ 'ip' => '203.0.113.50', 'now' => self::NOW, ];
        $user_unblock_params = [ 'user_id' => 42, 'rule' => 'users_auth', 'now' => self::NOW, ];
        $network = mt_rand(1, 0xffff);
        $never_limited_ip = sprintf('2001:db8:%x:%x::1', $network, $network);
        $never_unblock_params = [ 'ip' => $never_limited_ip, 'now' => self::NOW, ];
        Dj_App_Hooks::addFilter(Djebel_Plugin_Rate_Limit::FILTER_RULES, [ $this, 'filterRulesAddExactAuth' ]);

        try {
            $ip_count_results = $this->countTwoFailures($ip_params);
            $user_count_results = $this->countTwoFailures($user_params);
            $ip_over_obj = $rate_limit_obj->check($ip_params);
            $ip_unblock_obj = $rate_limit_obj->unblock($ip_unblock_params);
            $ip_after_obj = $rate_limit_obj->check($ip_params);
            $user_unblock_obj = $rate_limit_obj->unblock($user_unblock_params);
            $user_after_obj = $rate_limit_obj->check($user_params);
            $never_unblock_obj = $rate_limit_obj->unblock($never_unblock_params);
            $no_caller_obj = $rate_limit_obj->unblock();
        } finally {
            $is_removed = Dj_App_Hooks::removeFilter(Djebel_Plugin_Rate_Limit::FILTER_RULES, [ $this, 'filterRulesAddExactAuth' ]);
        }

        $this->assertTrue($ip_count_results[1]->counted);
        $this->assertTrue($user_count_results[1]->counted);
        $this->assertTrue($ip_over_obj->over_limit);
        $this->assertTrue($ip_unblock_obj->isSuccess());
        $this->assertSame(2, $ip_unblock_obj->cleared_count, 'one rule counted it: its IP and subnet counters');
        $this->assertFalse($ip_after_obj->over_limit, 'the IP has its budget back');
        $this->assertSame(1, $user_unblock_obj->cleared_count, 'one rule, one user counter');
        $this->assertFalse($user_after_obj->over_limit, 'the user has their budget back');
        $this->assertTrue($never_unblock_obj->isSuccess(), 'a caller with no counters is unblocked');
        $this->assertSame(0, $never_unblock_obj->cleared_count, 'nothing was there to clear');
        $this->assertSame(Djebel_Plugin_Rate_Limit::CODE_NO_CALLER, $no_caller_obj->code);
        $this->assertTrue($is_removed);
    }

    /**
     * Pins a request that names no route failing with its code, for check() and count() alike.
     */
    public function testCheckWithoutARouteFailsWithItsCode()
    {
        $rate_limit_obj = Djebel_Plugin_Rate_Limit::getInstance();
        $no_action_params = [ 'module' => 'users', 'ip' => '203.0.113.7', ];

        $check_res_obj = $rate_limit_obj->check($no_action_params);
        $this->assertTrue($check_res_obj->isError());
        $this->assertSame(Djebel_Plugin_Rate_Limit::CODE_NO_ROUTE, $check_res_obj->code);

        $count_res_obj = $rate_limit_obj->count($no_action_params);
        $this->assertTrue($count_res_obj->isError());
        $this->assertSame(Djebel_Plugin_Rate_Limit::CODE_NO_ROUTE, $count_res_obj->code);
    }

    /**
     * Pins buildCounterKeys() naming no counter without a rule, rather than counting under an empty
     * one.
     */
    public function testBuildCounterKeysWithoutARuleIsEmpty()
    {
        $rate_limit_obj = Djebel_Plugin_Rate_Limit::getInstance();
        $key_params = [ 'ip' => '203.0.113.7', 'now' => self::NOW, ];

        $counter_keys = $rate_limit_obj->buildCounterKeys($key_params);

        $this->assertEmpty($counter_keys);
    }

    /**
     * Pins the subnet a caller shares a budget with: a /24 for IPv4, a /64 for IPv6, and an address
     * that does not parse as its own key.
     */
    public function testGetSubnetKeyGroupsAddressesByNetwork()
    {
        $rate_limit_obj = Djebel_Plugin_Rate_Limit::getInstance();

        $v4_key = $rate_limit_obj->getSubnetKey('203.0.113.7');
        $this->assertSame('cb0071', $v4_key);

        $v4_other_net_key = $rate_limit_obj->getSubnetKey('203.0.114.7');
        $this->assertNotSame($v4_key, $v4_other_net_key);

        $v6_key = $rate_limit_obj->getSubnetKey('2001:db8:abcd:12::1');
        $v6_same_net_key = $rate_limit_obj->getSubnetKey('2001:db8:abcd:12:ffff::9');
        $this->assertSame($v6_key, $v6_same_net_key);

        $bad_key = $rate_limit_obj->getSubnetKey('not-an-ip');
        $this->assertSame('not-an-ip', $bad_key);
    }
}
