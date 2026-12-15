import unittest

from PySide6.QtGui import QImage
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication

from core.nubl_motion_indicator import MotionState, NublMotionIndicator


class NublMotionIndicatorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def test_all_states_render_and_transition(self):
        indicator = NublMotionIndicator(size=48)
        indicator.show()
        self.app.processEvents()
        for state in MotionState:
            with self.subTest(state=state.value):
                indicator.set_state(state)
                self.assertEqual(indicator.state, state.value)
                image = QImage(
                    indicator.size(),
                    QImage.Format.Format_ARGB32_Premultiplied,
                )
                image.fill(0)
                indicator.render(image)
                self.assertFalse(image.isNull())
                painted_pixels = sum(
                    image.pixelColor(x, y).alpha() > 0
                    for y in range(image.height())
                    for x in range(image.width())
                )
                self.assertGreater(painted_pixels, 0)
                self.assertTrue(indicator._visible_timer.isActive())
        indicator.hide()
        indicator.deleteLater()

    def test_hidden_indicator_stops_all_timers(self):
        indicator = NublMotionIndicator()
        indicator.set_state(MotionState.THINKING)
        self.assertFalse(indicator._visible_timer.isActive())

        indicator.show()
        self.app.processEvents()
        self.assertTrue(indicator._visible_timer.isActive())

        indicator.hide()
        self.app.processEvents()
        self.assertFalse(indicator._visible_timer.isActive())
        self.assertFalse(indicator._settle_timer.isActive())
        indicator.deleteLater()

    def test_idle_uses_a_slow_visible_pulse(self):
        indicator = NublMotionIndicator(fps=24)
        indicator.show()
        self.app.processEvents()
        self.assertTrue(indicator._visible_timer.isActive())
        self.assertGreaterEqual(indicator._visible_timer.interval(), 80)
        indicator.hide()
        indicator.deleteLater()

    def test_terminal_state_returns_to_idle(self):
        indicator = NublMotionIndicator()
        indicator.show()
        indicator.set_state(MotionState.SUCCESS)
        self.assertEqual(indicator.state, "success")
        QTest.qWait(1_100)
        self.assertEqual(indicator.state, "idle")
        indicator.hide()
        indicator.deleteLater()


if __name__ == "__main__":
    unittest.main()
