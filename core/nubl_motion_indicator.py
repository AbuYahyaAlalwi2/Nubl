"""
Nubl Motion Indicator — PySide6
--------------------------------
A lightweight, state-driven conversation activity indicator.

States:
  IDLE              quiet breathing
  THINKING          3 triangular-core particles + 6 orbital particles
  ANALYZING         scanning arc + measured particle pulses
  EXECUTING         two counter-moving particle tracks
  WAITING_APPROVAL  restrained amber hold/pulse
  SUCCESS           particles converge, then settle
  ERROR             restrained warning pulse

The widget is presentation only. The application must set its state from
real Orchestrator / Command Gateway events. Never infer execution from animation.
"""

from enum import Enum
import math
from PySide6.QtCore import Qt, QTimer, QPointF, Signal
from PySide6.QtGui import QColor, QPainter, QPen, QRadialGradient
from PySide6.QtWidgets import QWidget


class MotionState(str, Enum):
    IDLE = "idle"
    THINKING = "thinking"
    ANALYZING = "analyzing"
    EXECUTING = "executing"
    WAITING_APPROVAL = "waiting_approval"
    SUCCESS = "success"
    ERROR = "error"


class NublMotionIndicator(QWidget):
    """Compact animated indicator for a chat message or activity row."""

    stateChanged = Signal(str)

    def __init__(self, parent=None, size=76, fps=30):
        super().__init__(parent)
        self.setObjectName("NublMotionIndicator")
        self.setFixedSize(size, size)
        self._state = MotionState.IDLE
        self._phase = 0.0
        self._fps = max(1, fps)
        self._success_started = None
        self._visible_timer = QTimer(self)
        self._visible_timer.setTimerType(Qt.TimerType.PreciseTimer)
        self._visible_timer.setInterval(max(16, int(1000 / self._fps)))
        self._visible_timer.timeout.connect(self._tick)
        self._settle_timer = QTimer(self)
        self._settle_timer.setSingleShot(True)
        self._settle_timer.timeout.connect(
            lambda: self.set_state(MotionState.IDLE)
        )
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        self._sync_timer()

    @property
    def state(self):
        return self._state.value

    def set_state(self, state):
        """Call this only when the real application state changes."""
        if isinstance(state, str):
            state = MotionState(state)
        if state == self._state:
            return
        self._state = state
        self._success_started = self._phase if state == MotionState.SUCCESS else None
        self.stateChanged.emit(state.value)
        if state in {MotionState.SUCCESS, MotionState.ERROR}:
            self._settle_timer.start(1_000)
        else:
            self._settle_timer.stop()
        self._sync_timer()
        self.update()

    def _sync_timer(self):
        if self.isVisible():
            interval = 83 if self._state in {
                MotionState.IDLE,
                MotionState.WAITING_APPROVAL,
            } else max(16, int(1000 / self._fps))
            self._visible_timer.setInterval(interval)
            if not self._visible_timer.isActive():
                self._visible_timer.start()
            if (
                self._state in {MotionState.SUCCESS, MotionState.ERROR}
                and not self._settle_timer.isActive()
            ):
                self._settle_timer.start(1_000)
        else:
            self._visible_timer.stop()
            self._settle_timer.stop()

    def showEvent(self, event):
        super().showEvent(event)
        self._sync_timer()

    def hideEvent(self, event):
        self._visible_timer.stop()
        self._settle_timer.stop()
        super().hideEvent(event)

    def _tick(self):
        self._phase += 0.055
        self.update()

    @staticmethod
    def _point(cx, cy, radius, angle):
        return QPointF(cx + math.cos(angle) * radius,
                       cy + math.sin(angle) * radius)

    def _dot(self, painter, point, radius, color, glow=True):
        if glow:
            grad = QRadialGradient(point, radius * 3.2)
            halo = QColor(color)
            halo.setAlpha(65)
            grad.setColorAt(0.0, halo)
            grad.setColorAt(1.0, QColor(color.red(), color.green(), color.blue(), 0))
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(grad)
            painter.drawEllipse(point, radius * 3.2, radius * 3.2)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(color)
        painter.drawEllipse(point, radius, radius)

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        p.setCompositionMode(QPainter.CompositionMode.CompositionMode_SourceOver)

        side = min(self.width(), self.height())
        cx = self.width() / 2
        cy = self.height() / 2
        scale = side / 76.0
        t = self._phase
        blue = QColor("#36BDEB")
        cyan = QColor("#72DDF5")
        green = QColor("#42B99A")
        amber = QColor("#E49A50")
        muted = QColor("#AAB8C2")

        def ring(radius, color, width=1.0, start=0, span=360):
            pen = QPen(color, width * scale)
            pen.setCapStyle(Qt.PenCapStyle.RoundCap)
            p.setPen(pen)
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawArc(int(cx-radius*scale), int(cy-radius*scale),
                      int(2*radius*scale), int(2*radius*scale),
                      int(start*16), int(span*16))

        # Thin static guide rings anchor the visual without dominating the chat.
        guide = QColor("#B8C8D2")
        guide.setAlpha(85)
        ring(25, guide, 0.8)
        ring(16, guide, 0.7)

        if self._state == MotionState.IDLE:
            pulse = 0.5 + 0.5 * math.sin(t * 1.3)
            self._dot(p, QPointF(cx, cy), (3.0 + pulse) * scale, blue)

        elif self._state == MotionState.THINKING:
            # Inner triad: three particles move around a triangular orbit together.
            tri_r = 12 * scale
            for i in range(3):
                a = t * 0.85 + i * (2 * math.pi / 3) - math.pi / 2
                pulse = 0.5 + 0.5 * math.sin(t * 2.0)
                pt = QPointF(cx + math.cos(a) * tri_r,
                             cy + math.sin(a) * tri_r)
                self._dot(p, pt, (2.4 + pulse * 0.9) * scale, cyan)

            # Outer six: separate orbital path, opposite direction and slower rhythm.
            for i in range(6):
                a = -t * 0.48 + i * (2 * math.pi / 6)
                wobble = 1.5 * math.sin(t * 0.7 + i)
                r = (23 + wobble) * scale
                pt = QPointF(cx + math.cos(a) * r, cy + math.sin(a) * r)
                pulse = 0.5 + 0.5 * math.sin(t * 1.9)
                self._dot(p, pt, (1.5 + pulse * 0.65) * scale,
                          green if i % 3 == 0 else blue, glow=False)

        elif self._state == MotionState.ANALYZING:
            ring(23, blue, 2.0, start=int((t * 75) % 360), span=105)
            ring(17, green, 1.5, start=int((-t * 48) % 360), span=65)
            scan = self._point(cx, cy, 20 * scale, t * 1.8)
            self._dot(p, scan, 2.5 * scale, cyan)

        elif self._state == MotionState.EXECUTING:
            # Two independent lanes, travelling in opposite directions.
            ring(23, blue, 1.4, start=25, span=130)
            ring(17, green, 1.4, start=205, span=110)
            for i in range(3):
                a = t * 1.5 + i * 0.72
                self._dot(p, self._point(cx, cy, 23 * scale, a),
                          2.1 * scale, cyan, glow=False)
                b = -t * 1.15 + i * 0.9 + math.pi
                self._dot(p, self._point(cx, cy, 17 * scale, b),
                          1.9 * scale, green, glow=False)

        elif self._state == MotionState.WAITING_APPROVAL:
            # Stable amber arc: clearly different from active processing.
            pulse = 0.5 + 0.5 * math.sin(t * 1.4)
            ring(22, amber, 2.2, start=35, span=285)
            self._dot(p, QPointF(cx, cy), (3.0 + pulse) * scale, amber)

        elif self._state == MotionState.SUCCESS:
            # Green completion pulse with a short outward expansion.
            pulse = 0.5 + 0.5 * math.sin(t * 2.2)
            ring(18 + pulse * 5, green, 2.0)
            self._dot(p, QPointF(cx, cy), (3.2 + pulse) * scale, green)

        elif self._state == MotionState.ERROR:
            pulse = 0.5 + 0.5 * math.sin(t * 3.0)
            ring(21, amber, 2.0, start=35, span=290)
            self._dot(p, QPointF(cx, cy), (3.0 + pulse * 1.3) * scale,
                      amber)

        p.end()
