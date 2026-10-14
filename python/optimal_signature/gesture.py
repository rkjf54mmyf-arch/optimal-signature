# Copyright (c) 2026 Viorel Badescu, (619) 717-3973, viorelbadescu@icloud.com. Created 2026-10-11. All rights reserved.
"""Intent-gesture detection. Real mode uses MediaPipe Face Landmarker blendshapes
via OpenCV camera frames; mock mode needs no camera. No raw frames or biometric
templates are ever stored or returned — only the detected gesture label + score."""
from __future__ import annotations
from dataclasses import dataclass
import time

# Gesture -> MediaPipe blendshape names (ARKit-style 52 blendshapes)
GESTURES = {
    "wink_left": ["eyeBlinkLeft"],
    "wink_right": ["eyeBlinkRight"],
    "nostril_flare": ["noseSneerLeft", "noseSneerRight"],
    "mouth_open": ["jawOpen"],
    "smile": ["mouthSmileLeft", "mouthSmileRight"],
    "pucker": ["mouthPucker"],
    # Ear movement is not a MediaPipe blendshape; placeholder for a future model.
    "ear_wiggle": [],
}
THRESHOLD = 0.5


@dataclass(frozen=True)
class GestureResult:
    gesture: str
    score: float
    detected: bool
    mode: str
    timestamp: float


def classify(blendshapes: dict[str, float], gesture: str, threshold: float = THRESHOLD) -> GestureResult:
    if gesture not in GESTURES:
        raise ValueError(f"unknown gesture {gesture!r}")
    names = GESTURES[gesture]
    if not names:
        return GestureResult(gesture, 0.0, False, "unsupported", time.time())
    score = min(blendshapes.get(n, 0.0) for n in names)
    detected = score >= threshold
    # A wink must be one eye only (reject full blinks).
    if gesture.startswith("wink_"):
        other = "eyeBlinkRight" if gesture == "wink_left" else "eyeBlinkLeft"
        detected = detected and blendshapes.get(other, 0.0) < threshold / 2
    return GestureResult(gesture, float(score), detected, "classify", time.time())


class MockDetector:
    """Camera-free detector. `scripted` maps gesture->blendshape dict."""
    def __init__(self, succeed: bool = True):
        self.succeed = succeed

    def detect(self, gesture: str) -> GestureResult:
        bs = {n: (0.9 if self.succeed else 0.1) for n in GESTURES.get(gesture, [])}
        r = classify(bs, gesture)
        return GestureResult(r.gesture, r.score, r.detected, "mock", r.timestamp)


class CameraDetector:  # pragma: no cover - needs camera + model file
    """Uses MediaPipe Tasks FaceLandmarker (output_face_blendshapes=True).
    Download model: https://storage.googleapis.com/mediapipe-models/face_landmarker/face_landmarker/float16/1/face_landmarker.task"""
    def __init__(self, model_path: str = "face_landmarker.task", camera: int = 0, timeout_s: float = 5.0):
        import cv2, mediapipe as mp  # noqa
        from mediapipe.tasks.python import vision, BaseOptions
        self.cv2, self.mp, self.timeout = cv2, mp, timeout_s
        self.cam = camera
        self.lm = vision.FaceLandmarker.create_from_options(vision.FaceLandmarkerOptions(
            base_options=BaseOptions(model_asset_path=model_path),
            output_face_blendshapes=True, num_faces=1))

    def detect(self, gesture: str) -> GestureResult:
        cap = self.cv2.VideoCapture(self.cam)
        best = classify({}, gesture)
        end = time.time() + self.timeout
        try:
            while time.time() < end:
                ok, frame = cap.read()
                if not ok:
                    break
                img = self.mp.Image(image_format=self.mp.ImageFormat.SRGB,
                                    data=self.cv2.cvtColor(frame, self.cv2.COLOR_BGR2RGB))
                res = self.lm.detect(img)
                del frame, img  # never retain raw frames
                if res.face_blendshapes:
                    bs = {c.category_name: c.score for c in res.face_blendshapes[0]}
                    r = classify(bs, gesture)
                    if r.score > best.score:
                        best = r
                    if r.detected:
                        break
        finally:
            cap.release()
        return GestureResult(best.gesture, best.score, best.detected, "camera", time.time())
