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

namespace PluginProof\Code;

use PhpParser\Error;
use PhpParser\Node;
use PhpParser\NodeTraverser;
use PhpParser\NodeVisitor\NameResolver;
use PhpParser\ParserFactory;
use PhpParser\PhpVersion;
use PluginProof\Plugin\Plugin;

/**
 * All PHP code of a plugin with an index of its classes and functions.
 */
final class CodeBase
{
    /** @var array<string, SourceFile> */
    public array $files = [];

    /** @var array<string, Unit> */
    public array $units = [];

    /** @var array<string, ClassInfo> Classes by lower case name. */
    public array $classes = [];

    /** @var array<string, Unit> Functions by lower case name. */
    public array $functions = [];

    /** @var array<string, string> Files that could not be read, with the message. */
    public array $errors = [];

    /** @var array<string, Unit[]> Methods of all classes by lower case name. */
    private array $methodsByName = [];

    public function __construct(public readonly Plugin $plugin)
    {
        $parser = (new ParserFactory())->createForVersion(PhpVersion::fromComponents(8, 4));
        foreach ($plugin->files('php') as $path) {
            if (str_starts_with($path, 'lang/')) {
                continue;
            }
            $code = $plugin->read($path);
            try {
                $statements = $parser->parse($code) ?? [];
            } catch (Error $error) {
                $this->errors[$path] = $error->getMessage();
                continue;
            }
            $traverser = new NodeTraverser(new NameResolver(null, ['preserveOriginalNames' => true]));
            /** @var Node\Stmt[] $statements */
            $statements = $traverser->traverse($statements);
            $file = new SourceFile($path, $code, $statements);
            $this->files[$path] = $file;
            $this->index($file);
        }
    }

    public function classInfo(?string $name): ?ClassInfo
    {
        return $name === null ? null : ($this->classes[strtolower(ltrim($name, '\\'))] ?? null);
    }

    /**
     * Finds a method in a class, its traits and its parents.
     */
    public function method(?string $class, string $method): ?Unit
    {
        $seen = [];
        $queue = [$class];
        while ($queue !== []) {
            $info = $this->classInfo(array_shift($queue));
            if ($info === null || isset($seen[$info->key()])) {
                continue;
            }
            $seen[$info->key()] = true;
            if (isset($info->methods[strtolower($method)])) {
                return $info->methods[strtolower($method)];
            }
            array_push($queue, ...$info->traits);
            $queue[] = $info->parent;
        }
        return null;
    }

    /**
     * @return Unit[]
     */
    public function methodsNamed(string $method): array
    {
        return $this->methodsByName[strtolower($method)] ?? [];
    }

    /**
     * Names of a class, all its parents and its interfaces in lower case, also of those outside of the plugin.
     *
     * @return string[]
     */
    public function ancestors(string $class): array
    {
        $result = [];
        $queue = [strtolower(ltrim($class, '\\'))];
        while ($queue !== []) {
            $name = array_shift($queue);
            if (in_array($name, $result, true)) {
                continue;
            }
            $result[] = $name;
            $info = $this->classInfo($name);
            if ($info !== null) {
                array_push($queue, ...$info->interfaces);
                if ($info->parent !== null) {
                    $queue[] = strtolower($info->parent);
                }
            }
        }
        return $result;
    }

    /**
     * Whether a class is or extends one of the given classes. Names are compared without the namespace too, as older
     * plugins use the global aliases of Moodle.
     */
    public function isA(string $class, string ...$names): bool
    {
        foreach ($this->ancestors($class) as $ancestor) {
            foreach ($names as $name) {
                if ($ancestor === $name || str_ends_with($ancestor, '\\' . $name)) {
                    return true;
                }
            }
        }
        return false;
    }

    private function index(SourceFile $file): void
    {
        $top = [];
        $this->indexStatements($file, $file->statements, $top);
        $unit = new Unit('file:' . $file->path, $file, $top);
        $this->units[$unit->id] = $unit;
    }

    /**
     * @param Node\Stmt[] $statements
     * @param Node\Stmt[] $top Receives the statements outside of functions and classes.
     */
    private function indexStatements(SourceFile $file, array $statements, array &$top): void
    {
        foreach ($statements as $statement) {
            if ($statement instanceof Node\Stmt\Namespace_) {
                $this->indexStatements($file, $statement->stmts, $top);
            } elseif ($statement instanceof Node\Stmt\ClassLike) {
                $this->indexClass($file, $statement);
            } elseif ($statement instanceof Node\Stmt\Function_) {
                $name = ($statement->namespacedName ?? $statement->name)->toString();
                $unit = new Unit('function:' . $name, $file, $statement->stmts, $statement);
                $this->units[$unit->id] = $unit;
                $this->functions[strtolower($name)] = $unit;
            } elseif ($statement instanceof Node\Stmt\If_ && $this->holdsDeclarations($statement)) {
                $this->indexStatements($file, $statement->stmts, $top);
            } else {
                $top[] = $statement;
            }
        }
    }

    private function holdsDeclarations(Node\Stmt\If_ $statement): bool
    {
        foreach ($statement->stmts as $inner) {
            if ($inner instanceof Node\Stmt\ClassLike || $inner instanceof Node\Stmt\Function_) {
                return true;
            }
        }
        return false;
    }

    private function indexClass(SourceFile $file, Node\Stmt\ClassLike $node): void
    {
        if ($node->namespacedName === null) {
            return;
        }
        $parent = $node instanceof Node\Stmt\Class_ ? $node->extends?->toString() : null;
        $info = new ClassInfo($node->namespacedName->toString(), $parent, $node, $file);
        if ($node instanceof Node\Stmt\Class_ || $node instanceof Node\Stmt\Enum_) {
            $info->interfaces = array_map(static fn(Node\Name $n): string => $n->toLowerString(), $node->implements);
        }
        foreach ($node->getTraitUses() as $use) {
            foreach ($use->traits as $trait) {
                $info->traits[] = $trait->toLowerString();
            }
        }
        foreach ($node->getConstants() as $constants) {
            foreach ($constants->consts as $constant) {
                $info->constants[$constant->name->toString()] = $constant->value;
            }
        }
        foreach ($node->getProperties() as $property) {
            foreach ($property->props as $item) {
                $type = self::typeName($property->type) ?? self::documentedType($property);
                if ($type !== null) {
                    $info->propertyTypes[$item->name->toString()] = $type;
                }
                if (self::isNumber($property->type)) {
                    $info->harmlessProperties[$item->name->toString()] = true;
                }
                if ($item->default !== null) {
                    $info->propertyDefaults[$item->name->toString()] = $item->default;
                }
            }
        }
        foreach ($node->getMethods() as $method) {
            $name = $method->name->toLowerString();
            $unit = new Unit('method:' . $info->name . '::' . $method->name, $file, $method->stmts ?? [], $method, $info);
            $info->methods[$name] = $unit;
            $this->units[$unit->id] = $unit;
            $this->methodsByName[$name][] = $unit;
            foreach ($method->params as $param) {
                $type = self::typeName($param->type);
                $name = $param->var instanceof Node\Expr\Variable ? $param->var->name : null;
                if ($param->isPromoted() && $type !== null && is_string($name)) {
                    $info->propertyTypes[$name] = $type;
                }
                if ($param->isPromoted() && is_string($name) && self::isNumber($param->type)) {
                    $info->harmlessProperties[$name] = true;
                }
            }
        }
        $this->classes[$info->key()] = $info;
    }

    /**
     * Value of a constant expression, including constants of the classes of this plugin.
     */
    public function constant(?Node\Expr $expr, ?ClassInfo $inside, int $depth = 0): mixed
    {
        if ($expr instanceof Node\Expr\ClassConstFetch && $expr->class instanceof Node\Name && $depth < 5) {
            $class = in_array($expr->class->toLowerString(), ['self', 'static'], true)
                ? $inside : $this->classInfo($expr->class->toString());
            $name = $expr->name instanceof Node\Identifier ? $expr->name->toString() : '';
            for ($step = 0; $class !== null && $step < 10; $step++) {
                if (isset($class->constants[$name])) {
                    return $this->constant($class->constants[$name], $class, $depth + 1);
                }
                $class = $this->classInfo($class->parent);
            }
        }
        if ($expr instanceof Node\Expr\BinaryOp\Concat) {
            $left = $this->constant($expr->left, $inside, $depth);
            $right = $this->constant($expr->right, $inside, $depth);
            return is_scalar($left) && is_scalar($right) ? $left . $right : null;
        }
        return Literal::value($expr);
    }

    /**
     * The class of a type declaration, or null for built-in types and unions.
     */
    public static function typeName(?Node $type): ?string
    {
        if ($type instanceof Node\NullableType) {
            $type = $type->type;
        }
        if ($type instanceof Node\UnionType) {
            $names = array_filter($type->types, static fn(Node $t): bool => $t instanceof Node\Name);
            $type = count($names) === 1 ? reset($names) : null;
        }
        return $type instanceof Node\Name ? $type->toLowerString() : null;
    }

    private static function isNumber(?Node $type): bool
    {
        if ($type instanceof Node\NullableType) {
            $type = $type->type;
        }
        return $type instanceof Node\Identifier && in_array($type->toLowerString(), ['int', 'float', 'bool'], true);
    }

    private static function documentedType(Node\Stmt\Property $property): ?string
    {
        $comment = $property->getDocComment()?->getText() ?? '';
        if (preg_match('/@var\s+\\\\?([A-Za-z_][\w\\\\]*)/', $comment, $match) && str_contains($match[1], '\\')) {
            return strtolower($match[1]);
        }
        return null;
    }
}
