<?php
// PluginProof, a security scanner for Moodle plugins.
//
// Copyright 2026 Nexterday (https://github.com/nexterday)
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version. It comes without any warranty.
// See the LICENSE file for details.

declare(strict_types=1);

namespace PluginProof\Flow;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\NodeFinder;
use PluginProof\Code\Call;
use PluginProof\Code\ClassInfo;
use PluginProof\Code\Unit;
use PluginProof\Template\Runner;

/**
 * Functions, methods and objects of Moodle: what they return and what they print.
 */
final class CoreCalls
{
    private const RECORD = ['get_record', 'get_record_select', 'get_record_sql'];
    private const RECORDS = ['get_records', 'get_records_select', 'get_records_sql', 'get_records_list', 'get_recordset',
        'get_recordset_sql', 'get_recordset_select', 'get_recordset_list'];

    /** Position of the text that is printed as HTML, by function of html_writer. */
    private const WRITER = ['tag' => 1, 'nonempty_tag' => 1, 'div' => 0, 'span' => 0, 'link' => 1, 'label' => 0];

    /** Position of the attributes. */
    private const WRITER_ATTRIBUTES = ['tag' => 2, 'nonempty_tag' => 2, 'div' => 2, 'span' => 2, 'link' => 2,
        'start_tag' => 1, 'empty_tag' => 1, 'start_div' => 1, 'start_span' => 1, 'img' => 2];

    /** Functions of the renderer that print their first argument as HTML. */
    private const RENDERER_HTML = ['heading', 'box', 'container', 'heading_with_help'];

    private const QUESTION_HTML = ['formulation_and_controls', 'specific_feedback', 'correct_response',
        'general_feedback', 'num_parts_correct', 'hint', 'feedback', 'manual_comment'];

    /** Form elements that only accept values of their list. */
    private const FIXED_ELEMENTS = ['select', 'selectgroups', 'selectyesno', 'date_selector', 'date_time_selector'];

    /** @var array<string, array<string, string>> Types of form fields by class. */
    private array $forms = [];

    public ?Runner $templates = null;

    public function __construct(private readonly Interpreter $interpreter, private readonly World $world)
    {
    }

    /**
     * @param array<array-key, Value> $arguments
     * @return Value|null Null when this is not a call that is known here.
     */
    public function call(Call $call, ?Value $object, array $arguments, Frame $frame, bool $inPlugin): ?Value
    {
        if ($call->node instanceof Expr\FuncCall) {
            return $inPlugin ? null : $this->functionCall($call, $arguments, $frame);
        }
        if ($call->node instanceof Expr\StaticCall) {
            return $this->staticCall($call, $arguments, $frame, $inPlugin);
        }
        if ($object?->class === 'moodle_database' || $call->isDatabase()) {
            return $this->database($call, array_values($arguments), $frame);
        }
        if ($call->name === 'render_from_template') {
            return $this->renderTemplate($arguments[0] ?? Value::safe(), $arguments[1] ?? Value::safe());
        }
        if ($inPlugin) {
            return null;
        }
        return $this->methodCall($call, $object, $arguments, $frame);
    }

    /**
     * @param array<array-key, Value> $arguments
     */
    private function functionCall(Call $call, array $arguments, Frame $frame): ?Value
    {
        $file = $frame->file();
        $line = $call->line();
        switch ($call->name) {
            case 'required_param':
            case 'optional_param':
            case 'required_param_array':
            case 'optional_param_array':
                $name = $arguments[0] ?? Value::safe();
                $type = $arguments[str_starts_with($call->name, 'required') ? 1 : 2] ?? Value::safe();
                $text = 'The request parameter "' . ($name->constant() ?? '?') . '"';
                $origin = new Origin(Origin::REQUEST, $text, $file, $line);
                $value = Params::clean($type->constant(), $origin);
                return str_ends_with($call->name, '_array') ? Functions::listOf($value) : $value;
            case 'get_string':
                return $this->languageText($arguments);
            case 'array_map':
                $lists = array_slice(array_values($arguments), 1);
                $elements = array_map(fn(Value $list): Value => $this->interpreter->elements($list)[1], $lists);
                $list = new Value();
                $list->items = $this->callback($arguments[0] ?? Value::safe(), $elements, $frame);
                return $list;
            case 'array_filter':
            case 'array_walk':
            case 'usort':
            case 'uasort':
            case 'array_reduce':
            case 'iterator_apply':
                $list = $arguments[0] ?? Value::safe();
                $result = Value::safe();
                if (($arguments[1] ?? null)?->closure !== null) {
                    $element = $this->interpreter->elements($list)[1];
                    $result = $this->interpreter->callClosure($arguments[1], [$element, $element], $frame);
                }
                return $call->name === 'array_reduce' ? $result : $list;
            case 'preg_replace_callback':
                $match = Functions::listOf($arguments[2] ?? Value::safe());
                $new = $this->callback($arguments[1] ?? Value::safe(), [$match], $frame);
                return Functions::merge($arguments[2] ?? Value::safe(), $new);
            case 'call_user_func':
                return $this->callback($arguments[0] ?? Value::safe(), array_slice(array_values($arguments), 1), $frame);
            case 'header':
                $isPage = self::isPage($call->argument(0));
                $frame->html = $isPage ?? $frame->html;
                return Value::safe();
            case 'p':
                return Value::safe();
            case 'get_course':
                return Value::object('course');
            case 'get_coursemodule_from_id':
            case 'get_coursemodule_from_instance':
                return Value::object('cm_info');
            case 'get_course_and_cm_from_cmid':
            case 'get_course_and_cm_from_instance':
                $pair = new Value();
                $pair->fields = [Value::object('course'), Value::object('cm_info')];
                return $pair;
        }
        return Functions::apply($call, array_values($arguments), $file);
    }

    /**
     * @param Value[] $arguments
     */
    private function callback(Value $callback, array $arguments, Frame $frame): Value
    {
        if ($callback->closure !== null) {
            return $this->interpreter->callClosure($callback, $arguments, $frame);
        }
        $name = $callback->constant();
        if (is_string($name) && preg_match('/^\\\\?[a-z_]\w*$/i', $name)) {
            $name = ltrim($name, '\\');
            $node = new Expr\FuncCall(new Node\Name($name), [], ['startLine' => 0]);
            $result = Functions::apply(new Call($node, strtolower($name), null, null), $arguments, $frame->file());
            if ($result !== null) {
                return $result;
            }
        }
        return Value::unknown();
    }

    /**
     * @param array<array-key, Value> $arguments
     */
    private function staticCall(Call $call, array $arguments, Frame $frame, bool $inPlugin): ?Value
    {
        $class = $call->class ?? '';
        $short = substr($class, (int) strrpos('\\' . $class, '\\'));
        if ($short === 'html_writer') {
            return $this->writer($call, $arguments, $frame);
        }
        if ($inPlugin) {
            return null;
        }
        $name = $call->name;
        $file = $frame->file();
        if ($name === 'validate_parameters') {
            return $this->validated($arguments[0] ?? Value::safe(), $arguments[1] ?? Value::safe(), $file, $call->line());
        }
        if ($short === 'core_user' && in_array($name, ['get_user', 'get_support_user', 'get_noreply_user'], true)) {
            return Value::object('person');
        }
        if ($short === 'core_user' && $name === 'get_fullname') {
            return Value::of(Value::RAW, new Origin(Origin::PERSON, 'The name of a user', $file, $call->line()));
        }
        if ($short === 'core_text') {
            return Functions::apply(new Call($call->node, $name, null, null), array_values($arguments), $file)
                ?? ($arguments[0] ?? Value::safe());
        }
        if ($name === 'instance' && preg_match('/^context/', $short)) {
            return Value::object('context');
        }
        if ($short === 'closure' || $name === 'fromcallable') {
            return $arguments[0] ?? Value::unknown();
        }
        if (in_array($short, ['external_util', 'util'], true) && in_array($name, ['format_string', 'format_text'], true)) {
            return Value::unknown();
        }
        return null;
    }

    /**
     * @param array<array-key, Value> $arguments
     */
    private function writer(Call $call, array $arguments, Frame $frame): Value
    {
        $file = $frame->file();
        $line = $call->line();
        $how = "html_writer::$call->name()";
        $list = array_values($arguments);
        if (isset(self::WRITER[$call->name], $list[self::WRITER[$call->name]])) {
            $this->print($list[self::WRITER[$call->name]], $how, $frame, $line);
        }
        if ($call->name === 'select') {
            $this->print($list[0] ?? Value::safe(), $how, $frame, $line);
        } elseif ($call->name === 'alist') {
            $this->print($list[0] ?? Value::safe(), $how, $frame, $line);
        } elseif ($call->name === 'table') {
            foreach (['data', 'head', 'caption'] as $field) {
                $this->print($list[0]->fields[$field] ?? Value::safe(), $how, $frame, $line);
            }
        } elseif ($call->name === 'checkbox') {
            $this->print($list[3] ?? Value::safe(), $how, $frame, $line);
        }
        $attributes = $list[self::WRITER_ATTRIBUTES[$call->name] ?? -1] ?? null;
        foreach ($attributes->fields ?? [] as $name => $value) {
            if (str_starts_with((string) $name, 'data-')) {
                $decoded = $value->text(
                    static fn(string $s): string => Value::decode(Value::escape($s)),
                    "stored in the attribute $name",
                    $file,
                    $line
                );
                $decoded->json = $value->json;
                $this->interpreter->outputs()->rememberAttribute((string) $name, $decoded);
            }
        }
        return Value::safe();
    }

    /**
     * Reports text that is printed as HTML. What was reported is harmless afterwards.
     */
    private function print(Value $value, string $how, Frame $frame, int $line): void
    {
        if ($frame->html) {
            $this->interpreter->outputs()->html($value, $how, $frame->file(), $line);
        }
    }

    /**
     * @param array<array-key, Value> $arguments
     */
    private function methodCall(Call $call, ?Value $object, array $arguments, Frame $frame): ?Value
    {
        $name = $call->name;
        $class = $object->class ?? '';
        $list = array_values($arguments);
        $first = $list[0] ?? Value::safe();
        if ($name === 'render' && $first->class !== null) {
            return $this->renderObject($first, $object, $frame);
        }
        if ($name === 'get_renderer') {
            return Value::object($this->rendererClass((string) $first->constant()));
        }
        if ($name === 'js_call_amd') {
            $module = $first->constant();
            $function = ($list[1] ?? Value::safe('init'))->constant();
            if (is_string($module) && is_string($function)) {
                $this->interpreter->rememberScript($module, $function, $list[2] ?? Value::safe());
            }
            return Value::safe();
        }
        if (in_array($name, ['js_init_code', 'js_amd_inline'], true)) {
            $origin = $first->flatStates()[Value::RAW] ?? $first->flatStates()[Value::PLAIN] ?? null;
            if ($origin !== null) {
                $this->interpreter->outputs()->report(
                    'xss-script',
                    $origin,
                    "$origin->text is written into a script",
                    $name,
                    $frame->file(),
                    $call->line(),
                    'Pass it as a parameter of js_call_amd().'
                );
            }
            return Value::safe();
        }
        if (in_array($name, self::RENDERER_HTML, true) && ($class === 'core_renderer' || $this->isRenderer($class))) {
            $this->print($first, "\$OUTPUT->$name()", $frame, $call->line());
            return Value::safe();
        }
        if ($name === 'addelement' || $name === 'createelement') {
            $this->formElement($list, $frame, $call->line());
            return Value::object('form_element');
        }
        if ($name === 'get_data' && $class !== '' && $this->interpreter->code->isA($class, 'moodleform')) {
            return $this->formData($class, $frame, $call->line());
        }
        if ($name === 'get' && $class !== '' && $this->interpreter->code->isA($class, 'persistent')) {
            return $this->persistentField($class, (string) $first->constant(), $frame, $call->line());
        }
        if ($class === 'moodle_url' || $name === 'out') {
            return $name === 'out' ? Value::safe() : $object;
        }
        if (preg_match('/^get_(last_)?(qt|behaviour)_(var|data)$/', $name, $match)) {
            $isAny = $this->world->takesAnyAnswer((string) $first->constant());
            if ($isAny === false) {
                return Value::safe();
            }
            $origin = new Origin(
                Origin::REQUEST,
                'The answer of a student',
                $frame->file(),
                $call->line(),
                $isAny === true
            );
            $answer = Value::of(Value::RAW, $origin);
            return $match[3] === 'data' ? Functions::listOf($answer) : $answer;
        }
        if ($name === 'get_context_name') {
            $plain = ($list[2] ?? null)?->constant() === 'false';
            $origin = new Origin(Origin::RECORD, 'The name of a context', $frame->file(), $call->line());
            return Value::of($plain ? Value::PLAIN : Value::FORMATTED, $origin);
        }
        if (in_array($name, ['get_formatted_name', 'get_formatted_fullname', 'get_formatted_shortname'], true)) {
            $origin = new Origin(Origin::RECORD, 'A formatted name', $frame->file(), $call->line());
            $plain = ($first->fields['escape'] ?? null)?->constant() === 'false';
            return Value::of($plain ? Value::PLAIN : Value::FORMATTED, $origin);
        }
        if (
            in_array($name, ['get_string', 'user_picture', 'pix_icon', 'help_icon', 'action_icon', 'header', 'footer',
            'continue_button', 'box_start', 'box_end', 'container_start', 'container_end', 'image_url', 'get_id'], true)
        ) {
            return Value::safe();
        }
        if ($object?->table !== null && in_array($name, ['current', 'key'], true)) {
            return $object;
        }
        return null;
    }

    /**
     * @param array<array-key, Value> $arguments
     */
    public function unknownCall(Call $call, ?Value $object, array $arguments, Frame $frame): Value
    {
        foreach ($arguments as $argument) {
            if ($argument->closure !== null) {
                $this->interpreter->callClosure($argument, [], $frame);
            }
        }
        return Value::unknown();
    }

    /**
     * @param array<array-key, Value> $arguments
     */
    public function create(string $class, array $arguments, int $line, Frame $frame): ?Value
    {
        $short = substr($class, (int) strrpos('\\' . $class, '\\'));
        $list = array_values($arguments);
        if (in_array($short, ['moodle_url', 'url'], true)) {
            $url = Value::object('moodle_url');
            $origin = ($list[0] ?? Value::safe())->flatStates()[Value::RAW] ?? null;
            if ($origin !== null && $origin->category !== Origin::CORE) {
                $url->states[Value::PLAIN] = $origin;
            }
            return $url;
        }
        if ($short === 'external_value') {
            $value = Value::object('external_value');
            $value->fields = ['type' => $list[0] ?? Value::safe()];
            return $value;
        }
        if (in_array($short, ['external_function_parameters', 'external_single_structure'], true)) {
            $value = Value::object('external_structure');
            $value->fields = ($list[0] ?? Value::safe())->fields;
            return $value;
        }
        if ($short === 'external_multiple_structure') {
            $value = Value::object('external_list');
            $value->items = $list[0] ?? Value::unknown();
            return $value;
        }
        if ($short === 'lang_string') {
            return $this->languageText($list);
        }
        if ($short === 'html_table_cell') {
            $cell = Value::object('html_table_cell');
            $cell->fields = ['text' => $list[0] ?? Value::safe()];
            return $cell;
        }
        if ($short === 'html_table_row') {
            $row = Value::object('html_table_row');
            $row->fields = ['cells' => $list[0] ?? Value::safe()];
            return $row;
        }
        if (in_array($short, ['action_link', 'action_menu_link', 'action_menu_link_secondary'], true)) {
            $this->print($list[$short === 'action_link' ? 1 : 2] ?? Value::safe(), "new $short()", $frame, $line);
            return Value::object($short);
        }
        return null;
    }

    /**
     * What a web service gets after validate_parameters().
     */
    public function validated(Value $description, Value $given, string $file, int $line, string $name = ''): Value
    {
        if ($description->class === 'external_value') {
            $type = ($description->fields['type'] ?? Value::safe())->constant();
            $origin = new Origin(Origin::REQUEST, "The parameter \"$name\"", $file, $line);
            return Params::clean($type, $origin);
        }
        if ($description->class === 'external_list') {
            $inner = $description->items ?? Value::unknown();
            return Functions::listOf($this->validated($inner, Value::unknown(), $file, $line, $name));
        }
        if ($description->class === 'external_structure') {
            $result = new Value();
            foreach ($description->fields as $key => $field) {
                $result->fields[$key] = $this->validated($field, Value::unknown(), $file, $line, (string) $key);
            }
            return $result;
        }
        return $given;
    }

    /**
     * @param Value[] $list
     */
    private function database(Call $call, array $list, Frame $frame): Value
    {
        $name = $call->name;
        $file = $frame->file();
        $line = $call->line();
        $table = ($list[0] ?? Value::safe())->constant();
        $isSql = str_ends_with($name, '_sql') || str_ends_with($name, '_sql_menu') || $name === 'execute';
        $sql = $isSql ? 0 : (str_contains($name, '_select') ? ($name === 'set_field_select' ? 3 : 1) : null);
        if ($sql !== null && isset($list[$sql])) {
            $this->query($list[$sql], $name, $frame, $line);
        }
        if ($isSql) {
            $query = (string) $table;
            preg_match_all('/\{(\w+)\}/', $query, $match);
            $table = count(array_unique($match[1])) === 1 ? $match[1][0] : null;
        }
        $record = Value::object();
        $record->table = is_string($table) ? $table : '?';
        if (in_array($name, self::RECORD, true)) {
            return $record;
        }
        if (in_array($name, self::RECORDS, true)) {
            $records = new Value();
            $records->items = $record;
            return $records;
        }
        if (
            in_array($name, ['get_field', 'get_field_select', 'get_records_menu', 'get_fieldset',
            'get_records_select_menu', 'get_fieldset_select'], true)
        ) {
            $position = in_array($name, ['get_records_menu', 'get_records_select_menu'], true) ? 4 : 1;
            $field = (string) ($list[$position] ?? Value::safe())->constant();
            $field = str_contains($field, ',') ? trim(explode(',', $field)[1]) : $field;
            $value = $field === '' ? Value::unknown() : $this->world->column((string) $table, $field, $file, $line);
            return $name === 'get_field' || $name === 'get_field_select' ? $value : Functions::listOf($value);
        }
        if (in_array($name, ['insert_record', 'update_record', 'insert_record_raw', 'update_record_raw'], true)) {
            $this->remember((string) $table, $list[1] ?? Value::safe());
        } elseif ($name === 'insert_records') {
            $this->remember((string) $table, $this->interpreter->elements($list[1] ?? Value::safe())[1]);
        } elseif ($name === 'set_field' || $name === 'set_field_select') {
            $field = ($list[1] ?? Value::safe())->constant();
            if ($field !== null) {
                $this->world->storage->write((string) $table, (string) $field, $list[2] ?? Value::safe());
            }
        }
        $harmless = str_starts_with($name, 'count_') || str_starts_with($name, 'record_exists') || $name === 'insert_record'
            || str_starts_with($name, 'sql_') || in_array($name, ['delete_records', 'update_record', 'get_dbfamily'], true);
        return $harmless ? Value::safe() : Value::unknown();
    }

    private function remember(string $table, Value $record): void
    {
        if ($table === '' || !$this->world->schema->owns($table)) {
            return;
        }
        foreach ($this->world->schema->tables()[$table] as $field => $type) {
            $value = $record->fields[$field] ?? null;
            if ($value === null && ($record->isUnknown() || $record->items !== null)) {
                $value = Value::unknown();
            } elseif ($value === null && $record->table !== null && $record->table !== $table) {
                $value = $this->world->column($record->table, $field, '', 0);
            }
            if ($value !== null) {
                $this->world->storage->write($table, $field, $value);
            }
        }
    }

    /**
     * Text in a query that did not go in as a parameter.
     */
    private function query(Value $sql, string $method, Frame $frame, int $line): void
    {
        foreach ($sql->flatStates() as $state => $origin) {
            if ($state !== Value::UNKNOWN) {
                // Tools for reports store whole queries on purpose. Who may write them is for a person to judge.
                $isStoredQuery = preg_match('/^The field \w*(sql|query)\w* of the table/i', $origin->text) === 1;
                $origin = $isStoredQuery ? $origin->doubtful() : $origin;
                $this->interpreter->outputs()->report(
                    'sql-injection',
                    $origin,
                    "$origin->text is part of the query itself",
                    $method,
                    $frame->file(),
                    $line,
                    'Use a placeholder and hand the value over as a parameter.'
                );
                return;
            }
        }
    }

    private function renderTemplate(Value $name, Value $context): Value
    {
        foreach ($name->constants as $template) {
            $this->templates?->run((string) $template, $context);
        }
        return $name->constants === [] ? Value::unknown() : Value::safe();
    }

    /**
     * What $OUTPUT->render() does with an object of the plugin.
     */
    private function renderObject(Value $widget, ?Value $renderer, Frame $frame): ?Value
    {
        $class = (string) $widget->class;
        $code = $this->interpreter->code;
        $export = $code->method($class, 'export_for_template');
        $info = $code->classInfo($class);
        if ($info === null || $export === null) {
            return $info === null && $class !== 'moodle_url' ? Value::safe() : null;
        }
        $names = $code->method($class, 'get_template_name');
        $template = $names !== null
            ? $this->interpreter->run($names, [Value::unknown()], $widget, $frame->depth + 1)
            : Value::safe($code->plugin->component . '/' . substr($class, (int) strrpos('\\' . $class, '\\')));
        $context = $this->interpreter->run($export, [Value::object('core_renderer')], $widget, $frame->depth + 1);
        return $this->renderTemplate($template, $context);
    }

    private function rendererClass(string $component): string
    {
        $code = $this->interpreter->code;
        foreach ([$component . '\output\renderer', $component . '_renderer'] as $class) {
            if ($code->classInfo($class) !== null) {
                return $class;
            }
        }
        return 'core_renderer';
    }

    private function isRenderer(string $class): bool
    {
        return $class !== '' && $this->interpreter->code->isA(
            $class,
            'plugin_renderer_base',
            'core_renderer',
            'renderer_base',
            'qtype_renderer',
            'qtype_with_combined_feedback_renderer',
            'section_renderer'
        );
    }

    /** Form elements of Moodle. */
    private const ELEMENTS = ['advcheckbox', 'autocomplete', 'button', 'cancel', 'checkbox', 'choicedropdown', 'cohort',
        'course', 'date_selector', 'date_time_selector', 'defaultcustom', 'duration', 'editor', 'file', 'filemanager',
        'filepicker', 'filetypes', 'float', 'grading', 'group', 'header', 'hidden', 'html', 'htmleditor', 'listing',
        'modgrade', 'modvisible', 'password', 'passwordunmask', 'questioncategory', 'radio', 'recaptcha',
        'searchableselector', 'select', 'selectgroups', 'selectwithlink', 'selectyesno', 'static', 'submit',
        'submitlink', 'tags', 'text', 'textarea', 'url', 'warning'];

    /**
     * Forms print labels, options and static texts as HTML.
     *
     * @param Value[] $list
     */
    private function formElement(array $list, Frame $frame, int $line): void
    {
        $type = ($list[0] ?? Value::safe())->constant();
        if (is_string($type) && !in_array($type, self::ELEMENTS, true)) {
            // An element that the plugin brings along may escape its label.
            return;
        }
        $texts = match ($type) {
            'html' => [1],
            // The value of a hidden field is escaped by the form.
            'hidden' => [],
            'static', 'select', 'autocomplete', 'selectgroups', 'checkbox', 'advcheckbox', 'radio' => [2, 3],
            'header' => [2],
            default => [2],
        };
        foreach ($texts as $position) {
            $this->print($list[$position] ?? Value::safe(), "the form element \"$type\"", $frame, $line);
        }
    }

    /**
     * Only those parts of the third argument that the English text really uses.
     *
     * @param array<int|string, Value> $arguments
     */
    private function languageText(array $arguments): Value
    {
        $given = $arguments[2] ?? $arguments['a'] ?? Value::safe();
        $component = $arguments[1] ?? $arguments['component'] ?? null;
        $key = (string) ($arguments[0] ?? $given)->constant();
        $names = $given->isStructure() ? $this->world->placeholders($key, (string) $component?->constant()) : null;
        if ($names === null || ($given->fields === [] && $given->items === null)) {
            return Functions::merge($given);
        }
        $used = new Value();
        $used->states = $given->states;
        foreach ($names as $name) {
            $used->items = Value::join($used->items, $given->fields[$name] ?? $given->items);
        }
        return Functions::merge($used);
    }

    private function formData(string $class, Frame $frame, int $line): Value
    {
        if (!isset($this->forms[$class])) {
            $this->forms[$class] = [];
            $info = $this->interpreter->code->classInfo($class);
            for ($step = 0; $info !== null && $step < 5; $step++) {
                $this->forms[$class] += $this->formTypes($info);
                $info = $this->interpreter->code->classInfo($info->parent);
            }
        }
        $data = Value::object('form_data');
        $data->states = Value::unknown()->states;
        foreach ($this->forms[$class] as $name => $type) {
            $origin = new Origin(Origin::REQUEST, Origin::FORM . " \"$name\"", $frame->file(), $line);
            $data->fields[$name] = Params::clean($type, $origin);
        }
        return $data;
    }

    /**
     * @return array<string, string>
     */
    private function formTypes(ClassInfo $info): array
    {
        $types = [];
        foreach ((new NodeFinder())->findInstanceOf([$info->node], Expr\MethodCall::class) as $node) {
            if ($node->name instanceof Node\Identifier && $node->name->toLowerString() === 'settype') {
                $name = $this->interpreter->code->constant($node->getArgs()[0]->value ?? null, $info);
                $type = $this->interpreter->code->constant($node->getArgs()[1]->value ?? null, $info);
                if (is_string($name) && is_string($type)) {
                    $types[$name] ??= $type;
                }
            } elseif ($node->name instanceof Node\Identifier && $node->name->toLowerString() === 'addelement') {
                $element = $this->interpreter->code->constant($node->getArgs()[0]->value ?? null, $info);
                $name = $this->interpreter->code->constant($node->getArgs()[1]->value ?? null, $info);
                if (is_string($name) && in_array($element, self::FIXED_ELEMENTS, true)) {
                    $types[$name] = 'PARAM_ALPHA';
                }
            }
        }
        return $types;
    }

    private function persistentField(string $class, string $field, Frame $frame, int $line): ?Value
    {
        $define = $this->interpreter->code->method($class, 'define_properties');
        if ($define === null || $field === '') {
            return null;
        }
        $properties = $this->interpreter->run($define, [], null, $frame->depth + 1);
        $type = $properties->fields[$field]->fields['type'] ?? null;
        if ($type === null) {
            return Value::safe();
        }
        // Nothing is known about who fills it in, which matters most for addresses.
        $isCertain = $type->constant() !== 'url' && !preg_match('/(link|url|href)$/i', $field);
        $origin = new Origin(Origin::RECORD, "The property $field of $class", $frame->file(), $line, $isCertain);
        return Params::clean($type->constant(), $origin);
    }

    public function echoed(Value $value, Frame $frame, int $line): void
    {
        if ($frame->html) {
            $this->interpreter->outputs()->html($value, 'echo', $frame->file(), $line);
        }
    }

    /**
     * Methods whose result Moodle prints as it is.
     */
    public function returned(Frame $frame, Value $value, int $line): void
    {
        $class = $frame->unit->class;
        if ($frame->depth > 0 || !$frame->html || $frame->unit->node === null) {
            return;
        }
        $name = strtolower(substr($frame->unit->id, (int) strrpos($frame->unit->id, ':') + 1));
        if ($class === null) {
            if (str_contains($name, '_output_fragment_')) {
                $this->print($value, 'the fragment', $frame, $line);
            }
            return;
        }
        $isA = fn(string ...$names): bool => $this->interpreter->code->isA($class->name, ...$names);
        $printed = (str_starts_with($name, 'col_') || $name === 'other_cols') && $isA('table_sql', 'flexible_table')
            || str_starts_with($name, 'render_') && $this->isRenderer($class->name)
            || in_array($name, self::QUESTION_HTML, true) && $isA('qtype_renderer', 'qtype_with_combined_feedback_renderer');
        if ($printed) {
            $this->print($value, "$name()", $frame, $line);
        }
    }

    /**
     * Blocks hand their content over in $this->content.
     */
    public function propertySet(Frame $frame, Value $holder, string $name, Value $value, int $line): void
    {
        $class = $frame->unit->class;
        if (
            in_array($name, ['text', 'footer'], true) && $class !== null
            && str_ends_with(strtolower($frame->unit->id), '::get_content')
            && $this->interpreter->code->isA($class->name, 'block_base', 'block_list')
        ) {
            $this->print($value, 'the block', $frame, $line);
        }
    }

    /**
     * Conditions with a known answer while a page is shown. Tables write other text into downloads.
     */
    public function knownAnswer(Expr $condition): ?bool
    {
        if ($condition instanceof Expr\BooleanNot) {
            $answer = $this->knownAnswer($condition->expr);
            return $answer === null ? null : !$answer;
        }
        if ($condition instanceof Expr\MethodCall && $condition->name instanceof Node\Identifier) {
            return $condition->name->toLowerString() === 'is_downloading' && $condition->getArgs() === [] ? false : null;
        }
        // Set only while tests run.
        if ($condition instanceof Expr\ConstFetch) {
            return in_array($condition->name->toString(), ['PHPUNIT_TEST', 'BEHAT_SITE_RUNNING'], true) ? false : null;
        }
        if ($condition instanceof Expr\BinaryOp\BooleanAnd) {
            $isNever = $this->knownAnswer($condition->left) === false || $this->knownAnswer($condition->right) === false;
            return $isNever ? false : null;
        }
        return null;
    }

    public function endsRequest(Expr $expr): bool
    {
        return $expr instanceof Expr\FuncCall && $expr->name instanceof Node\Name
            && in_array($expr->name->toLowerString(), ['redirect', 'print_error', 'send_stored_file', 'send_file',
                'send_temp_file', 'send_file_not_found', 'send_header_404'], true);
    }

    /**
     * What header() says about the answer: a page, something else, or null when it says nothing.
     */
    public static function isPage(?Expr $header): ?bool
    {
        while ($header instanceof Expr\BinaryOp\Concat) {
            $header = $header->left;
        }
        $first = $header instanceof Node\Scalar\InterpolatedString ? ($header->parts[0] ?? null) : $header;
        $text = $first instanceof Node\Scalar\String_ || $first instanceof Node\InterpolatedStringPart
            ? strtolower($first->value) : '';
        if (preg_match('/^content-type:\s*\S/', $text)) {
            return str_contains($text, 'html') || str_contains($text, 'svg');
        }
        // The browser saves the answer and does not show it.
        return preg_match('/^content-disposition:\s*attachment/', $text) ? false : null;
    }
}
