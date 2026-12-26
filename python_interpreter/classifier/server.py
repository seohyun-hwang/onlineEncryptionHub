import os
import sys
import threading
import time
from concurrent import futures

import grpc
import joblib
import numpy as np

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE_DIR)

import honeypot_pb2
import honeypot_pb2_grpc

MODEL_DIR = os.getenv("MODEL_DIR", BASE_DIR)
POLL_SECONDS = int(os.getenv("MODEL_POLL_SECONDS", "30"))


class BotClassifierService(honeypot_pb2_grpc.BotClassifierServicer):
    def __init__(self):
        self._lock = threading.RLock()
        self.model = None
        self.scaler = None
        self._loaded_signature = None

        self._load_if_updated(initial=True)

        reloader = threading.Thread(target=self._watch_loop, daemon=True)
        reloader.start()

    def _resolve_artifact_paths(self):
        candidates = [
            os.path.join(MODEL_DIR, "current"),
            MODEL_DIR,
            BASE_DIR,
        ]
        for directory in candidates:
            real_dir = os.path.realpath(directory)
            model_path = os.path.join(real_dir, "bot_model.pkl")
            scaler_path = os.path.join(real_dir, "scaler.pkl")
            if (
                    os.path.exists(model_path) and os.path.getsize(model_path) > 0
                    and os.path.exists(scaler_path) and os.path.getsize(scaler_path) > 0
            ):
                return model_path, scaler_path
        return None, None

    def _load_if_updated(self, initial: bool = False):
        model_path, scaler_path = self._resolve_artifact_paths()
        if not model_path:
            if initial:
                print("Classifier Service Initialized (no .pkl files found — using heuristic fallback).", flush=True)
            return

        sig = (model_path, os.path.getmtime(model_path), os.path.getmtime(scaler_path))
        if sig == self._loaded_signature:
            return

        try:
            new_model = joblib.load(model_path)
            new_scaler = joblib.load(scaler_path)
            with self._lock:
                self.model = new_model
                self.scaler = new_scaler
                self._loaded_signature = sig
            tag = "Initialized" if initial else "HotReload"
            print(f"[{tag}] Loaded ML model from {os.path.dirname(model_path)}", flush=True)
        except Exception as exc:
            print(f"[HotReload] Failed to load {model_path}: {exc} (keeping previous model)", flush=True)

    def _watch_loop(self):
        while True:
            time.sleep(POLL_SECONDS)
            self._load_if_updated(initial=False)

    def classifyTraffic(self, request, context):
        with self._lock:
            model = self.model
            scaler = self.scaler

        if model is not None and scaler is not None:
            features = np.array([[
                request.request_rate,
                request.time_variance,
                request.invalid_path_ratio,
                request.payload_entropy,
            ]], dtype=float)

            scaled = scaler.transform(features)
            classes = list(model.classes_)
            bot_col = classes.index(1) if 1 in classes else classes.index(True)

            is_bot = bool(model.predict(scaled)[0])
            confidence = float(model.predict_proba(scaled)[0][bot_col])
        else:
            is_bot = False
            confidence = 0.10
            if request.request_rate > 5.0 or request.invalid_path_ratio > 0.5:
                is_bot = True
                confidence = 0.95
            elif request.time_variance < 0.1 and request.request_rate > 2.0:
                is_bot = True
                confidence = 0.85

        print(f"Verdict: Bot={is_bot} (Confidence: {confidence:.2f})", flush=True)
        return honeypot_pb2.PredictionResult(is_bot=is_bot, confidence=confidence)


def serve():
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=10))
    honeypot_pb2_grpc.add_BotClassifierServicer_to_server(BotClassifierService(), server)
    server.add_insecure_port("0.0.0.0:50051")
    print("Python gRPC Bot Classifier started on port 50051...", flush=True)
    server.start()
    server.wait_for_termination()


if __name__ == "__main__":
    serve()