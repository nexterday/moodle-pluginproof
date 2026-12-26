<?php
namespace local_ppdemo;

/**
 * Tests that miss two checks on purpose.
 *
 * @covers \local_ppdemo\gate
 */
final class gate_test extends \advanced_testcase {
    public function test_a_student_is_refused(): void {
        $this->resetAfterTest();
        $course = $this->getDataGenerator()->create_course();
        $this->setUser($this->getDataGenerator()->create_and_enrol($course));
        $this->expectException(\required_capability_exception::class);
        gate::tested($course->id);
    }

    public function test_an_administrator_may(): void {
        $this->resetAfterTest();
        $this->setAdminUser();
        $this->assertSame(0, gate::untested($this->getDataGenerator()->create_course()->id));
    }

    public function test_only_the_writer(): void {
        $this->resetAfterTest();
        $course = $this->getDataGenerator()->create_course();
        $this->setUser($this->getDataGenerator()->create_and_enrol($course));
        $this->expectException(\moodle_exception::class);
        gate::own((object) ['courseid' => $course->id, 'userid' => 1]);
    }
}
