<?php
namespace local_gates;

class board {
    public static function load($id) {
        $board = new board();
        return $board;
    }

    public function require_view() {
        require_login();
    }

    public function get_post() {
        return new post();
    }
}
