<?php
namespace local_leaky\output;
class card implements \renderable, \templatable {
    private string $text;
    public function __construct(private readonly \stdClass $user, string $text) {
        $this->text = $text;
    }
    public function export_for_template(\renderer_base $output): array {
        return ['who' => fullname($this->user), 'text' => $this->text];
    }
}
