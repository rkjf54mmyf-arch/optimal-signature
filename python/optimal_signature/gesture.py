# Copyright (c) 2026 Viorel Badescu, (619) 717-3973, viorelbadescu@icloud.com. Created 2026-10-11. All rights reserved.
"""Intent-gesture detection. Camera frames are processed in memory and discarded.
Only the detected gesture label and score are kept."""
from __future__ import annotations
from dataclasses import dataclass
import hashlib, math, os, time, urllib.request
from pathlib import Path
from .keys import data_dir, ensure_private_dir, write_file

# Gesture -> MediaPipe blendshape names (ARKit-style 52 blendshapes)
GESTURES = {
    "wink_left": ["eyeBlinkLeft"],
    "wink_right": ["eyeBlinkRight"],
    "nostril_flare": ["noseSneerLeft", "noseSneerRight"],
    "mouth_open": ["jawOpen"],
    "smile": ["mouthSmileLeft", "mouthSmileRight"],
    "pucker": ["mouthPucker"],
    # Ear movement is not a MediaPipe blendshape.
    "ear_wiggle": [],
}
SUPPORTED = tuple(g for g, names in GESTURES.items() if names)
THRESHOLD = 0.5
MODEL_URL = "https://storage.googleapis.com/mediapipe-models/face_landmarker/face_landmarker/float16/1/face_landmarker.task"
MODEL_SHA256 = "64184e229b263107bc2b804c6625db1341ff2bb731874b0bcc2fe6544e0bc9ff"
MODEL_SIZE = 3758596


class CameraError(ValueError):
    pass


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

    def value(n):
        try:
            v = float(blendshapes.get(n, 0.0))
        except (TypeError, ValueError):
            return 0.0
        return v if math.isfinite(v) else 0.0

    score = min(value(n) for n in names)
    detected = score >= threshold
    # A wink must be one eye only (reject full blinks).
    if gesture.startswith("wink_"):
        other = "eyeBlinkRight" if gesture == "wink_left" else "eyeBlinkLeft"
        # Missing information about the other eye must not count as a wink.
        other_value = blendshapes.get(other)
        try:
            ov = float(other_value)
            other_open = math.isfinite(ov) and 0 <= ov < threshold / 2
        except (TypeError, ValueError):
            other_open = False
        detected = detected and other_open
    return GestureResult(gesture, float(score), detected, "classify", time.time())


class MockDetector:
    """Camera-free detector used only for explicitly simulated demo records."""
    def __init__(self, succeed: bool = True):
        self.succeed = succeed

    def detect(self, gesture: str) -> GestureResult:
        bs = {n: (0.9 if self.succeed else 0.1) for n in GESTURES.get(gesture, [])}
        if gesture.startswith("wink_"):
            bs["eyeBlinkRight" if gesture == "wink_left" else "eyeBlinkLeft"] = 0.0
        r = classify(bs, gesture)
        return GestureResult(r.gesture, r.score, r.detected, "mock", r.timestamp)


def model_file(directory=None, model: str | None = None) -> Path:
    if model:
        return Path(model).expanduser()
    return data_dir(directory) / "face_landmarker.task"


def download_model(directory=None, model: str | None = None) -> Path:
    p = model_file(directory, model)
    if p.is_file() and hashlib.sha256(p.read_bytes()).hexdigest() == MODEL_SHA256:
        return p
    if p.exists() or p.is_symlink():
        raise CameraError(f"a different file already exists at {p}; move it or choose another model path")
    ensure_private_dir(p.parent)
    try:
        with urllib.request.urlopen(MODEL_URL, timeout=30) as response:
            data = response.read(MODEL_SIZE + 1)
    except OSError as e:
        raise CameraError(f"could not download camera model: {e}") from None
    if len(data) != MODEL_SIZE or hashlib.sha256(data).hexdigest() != MODEL_SHA256:
        raise CameraError("downloaded camera model failed its checksum")
    write_file(p, data)
    return p


class CameraDetector:
    """Uses MediaPipe Tasks FaceLandmarker on a camera attached to this computer."""
    def __init__(self, model_path: str | os.PathLike = "face_landmarker.task", camera: int = 0,
                 timeout_s: float = 10.0, required_frames: int = 3):
        if timeout_s <= 0 or not math.isfinite(timeout_s):
            raise CameraError("camera timeout must be a positive number")
        if not Path(model_path).is_file():
            raise CameraError(f"camera model not found: {model_path}. Run 'optimal-signature download-model'.")
        try:
            import cv2, mediapipe as mp
            from mediapipe.tasks.python import vision, BaseOptions
        except ImportError as e:
            raise CameraError("camera support is not installed. Install the 'camera' extra; see README.") from e
        self.cv2, self.mp, self.timeout = cv2, mp, timeout_s
        self.cam = camera
        self.required_frames = required_frames
        try:
            self.lm = vision.FaceLandmarker.create_from_options(vision.FaceLandmarkerOptions(
                base_options=BaseOptions(model_asset_buffer=Path(model_path).read_bytes()),
                output_face_blendshapes=True, num_faces=2))
        except Exception as e:
            raise CameraError(f"could not load camera model: {e}") from e

    def close(self):
        if self.lm is not None:
            self.lm.close()
            self.lm = None

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

    def detect(self, gesture: str) -> GestureResult:
        if gesture not in SUPPORTED:
            raise CameraError(f"unsupported gesture: {gesture}")
        cap = self.cv2.VideoCapture(self.cam)
        best = classify({}, gesture)
        end = time.monotonic() + self.timeout
        consecutive = 0
        try:
            if not cap.isOpened():
                raise CameraError(f"could not open camera {self.cam}")
            while time.monotonic() < end:
                ok, frame = cap.read()
                if not ok:
                    raise CameraError(f"could not read from camera {self.cam}")
                img = self.mp.Image(image_format=self.mp.ImageFormat.SRGB,
                                    data=self.cv2.cvtColor(frame, self.cv2.COLOR_BGR2RGB))
                res = self.lm.detect(img)
                del frame, img  # never retain raw frames
                # Reject frames containing more than one face.
                if res.face_blendshapes and len(res.face_blendshapes) == 1:
                    bs = {c.category_name: c.score for c in res.face_blendshapes[0]}
                    r = classify(bs, gesture)
                    if r.detected:
                        consecutive += 1
                        if consecutive >= self.required_frames:
                            best = r
                            break
                    else:
                        consecutive = 0
                        if r.score > best.score:
                            # Keep the score, but never report an unconfirmed frame as detected.
                            best = GestureResult(r.gesture, r.score, False, "camera", r.timestamp)
                else:
                    consecutive = 0
                time.sleep(0.03)
        finally:
            cap.release()
        return GestureResult(best.gesture, best.score, best.detected, "camera", time.time())
