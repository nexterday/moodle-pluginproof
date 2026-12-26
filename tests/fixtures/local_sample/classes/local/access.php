<?php
namespace local_sample\local;
class access extends base {
    public static function for_course(int $id): self {
        $context = \context_course::instance($id);
        require_login($id);
        require_capability('local/sample:view', $context);
        return new self();
    }
    public static function deleted($event): void {
    }
}
