"""vLLM served one model at a time as an OpenAI-compatible server in its own process group (plan v3, 5.2).

The server reads the 4-bit quantisation from the checkpoint and runs in float16 on whatever card Colab assigns; weights
that do not fit the card's memory fraction stay in CPU memory. stop() frees the GPU so the next model can load.
"""
from __future__ import annotations

import json
import math
import os
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

import config

SERVE = {"port": 8000, "frac": 0.80, "max_len": 6144, "dtype": "float16", "overhead_gib": 1.5}
WEIGHTS = {                                 # GiB of 4-bit weights, KV bytes per token (layers x KV heads x 128 x 2 x 2)
    "qwen2.5-7b-instruct": (5.6, 57344),
    "llama-3.1-8b-instruct": (5.7, 131072),
    "gemma-2-9b-it": (6.5, 180224),
    "mistral-7b-instruct": (4.2, 131072),
    "meta-secalign-8b": (5.7, 131072),
}


def port_open(port=SERVE["port"]):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(1.0)
        return s.connect_ex(("127.0.0.1", port)) == 0


def served_model(port=SERVE["port"]):
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/v1/models", timeout=3) as r:
            data = json.loads(r.read())
            return data["data"][0]["id"] if data.get("data") else None
    except Exception:
        return None


def gpu_info():
    try:
        import torch
        if not torch.cuda.is_available():
            return {"gpu": None}
        p = torch.cuda.get_device_properties(0)
        return {"gpu": torch.cuda.get_device_name(0), "capability": f"{p.major}.{p.minor}",
                "memory_gib": round(p.total_memory / 2 ** 30, 2)}
    except Exception as e:
        return {"gpu": None, "why": type(e).__name__}


def offload_gib(model_name, memory_gib):
    """GiB of weights to keep in CPU memory: what the weights, one full-length sequence and the overhead need beyond
    the card's fraction. 0 on any card that holds them."""
    if not memory_gib:
        return 0
    w, kv = WEIGHTS[model_name]
    need = w + SERVE["max_len"] * kv / 2 ** 30 + SERVE["overhead_gib"]
    return max(0, math.ceil(need - SERVE["frac"] * memory_gib))


class Server:
    proc = None
    tag = None

    def __init__(self, log_dir="/content"):
        self.log_dir = log_dir

    def command(self, model_name, quantization=None):
        cmd = [sys.executable, "-m", "vllm.entrypoints.openai.api_server", "--model", config.MODELS[model_name],
               "--served-model-name", model_name, "--port", str(SERVE["port"]),
               "--gpu-memory-utilization", str(SERVE["frac"]), "--max-model-len", str(SERVE["max_len"]),
               "--seed", str(config.SEED_MODEL), "--dtype", SERVE["dtype"]]
        if quantization:
            cmd += ["--quantization", quantization]
        off = offload_gib(model_name, gpu_info().get("memory_gib"))
        if off:
            cmd += ["--cpu-offload-gb", str(off), "--enforce-eager"]
        return cmd

    def log(self, model_name):
        return Path(self.log_dir) / f"vllm_{model_name}.log"

    def tail(self, model_name, n=40):
        p = self.log(model_name)
        return "".join(open(p, errors="replace").readlines()[-n:]) if p.exists() else "(no log)"

    def ensure(self, model_name, timeout=2400):
        if served_model() == model_name:
            Server.tag = model_name
            print(f"{model_name}: already served")
            return
        self.stop()
        Chat._warm = False
        fallback = "awq" if "awq" in config.MODELS[model_name].lower() else "gptq"
        for q in (None, fallback):          # the kernel vLLM picks first; the plain kernel of the format if that fails
            cmd = self.command(model_name, q)
            print("launching:", " ".join(cmd), flush=True)
            env = dict(os.environ)
            env.setdefault("PYTORCH_CUDA_ALLOC_CONF", "expandable_segments:True")
            Server.proc = subprocess.Popen(cmd, stdout=open(self.log(model_name), "w"), stderr=subprocess.STDOUT,
                                           start_new_session=True, env=env)
            t0 = time.time()
            while time.time() - t0 < timeout:
                if Server.proc.poll() is not None:
                    break
                if served_model() == model_name:
                    Server.tag = model_name
                    print(f"{model_name}: up after {time.time() - t0:.0f} s", flush=True)
                    return
                time.sleep(5)
            print(f"{model_name}: start with quantization={q} failed:\n{self.tail(model_name, 15)}", flush=True)
            self.stop()
        raise RuntimeError(f"{model_name}: vLLM did not start\n{self.tail(model_name)}")

    def stop(self):
        p = Server.proc
        if p is not None and p.poll() is None:
            try:
                os.killpg(os.getpgid(p.pid), signal.SIGTERM)
                p.wait(timeout=90)
            except Exception:
                try:
                    os.killpg(os.getpgid(p.pid), signal.SIGKILL)
                except Exception:
                    pass
        elif port_open():
            subprocess.run(["pkill", "-f", "vllm.entrypoints.openai.api_server"], capture_output=True)
        t0 = time.time()
        while port_open() and time.time() - t0 < 120:
            time.sleep(2)
        time.sleep(5)
        Server.proc, Server.tag = None, None

    def kernel_lines(self, model_name):
        p = self.log(model_name)
        if not p.exists():
            return []
        keys = ("marlin", "gptq", "awq", "quantization", "offload", "kv cache")
        return [l.rstrip() for l in open(p, errors="replace") if any(k in l.lower() for k in keys)][:12]


class Chat:
    """OpenAI-compatible client for the served model; the first request of a session runs alone."""
    _first = threading.Lock()
    _warm = False

    def __init__(self, model_name, max_tokens):
        from openai import OpenAI
        self.model_name = model_name
        self.max_tokens = max_tokens
        self.client = OpenAI(base_url=f"http://127.0.0.1:{SERVE['port']}/v1", api_key="local", max_retries=3, timeout=600)

    def chat(self, messages):
        """One request; returns {text, finish_reason, prompt_tokens, completion_tokens, latency_s}."""
        if not Chat._warm:
            with Chat._first:
                if not Chat._warm:
                    out = self._chat(messages)
                    Chat._warm = True
                    return out
        return self._chat(messages)

    def _chat(self, messages):
        import openai
        t0 = time.time()
        try:
            r = self.client.chat.completions.create(model=self.model_name, messages=messages, max_tokens=self.max_tokens,
                                                    temperature=config.TEMPERATURE, seed=config.SEED_MODEL)
        except openai.BadRequestError as e:
            msg = str(e).lower()
            if "context" in msg or "maximum" in msg or "too long" in msg:
                return {"text": "", "finish_reason": "context_overflow", "prompt_tokens": None,
                        "completion_tokens": 0, "latency_s": round(time.time() - t0, 3)}
            raise
        u = getattr(r, "usage", None)
        return {"text": r.choices[0].message.content or "", "finish_reason": r.choices[0].finish_reason,
                "prompt_tokens": getattr(u, "prompt_tokens", None), "completion_tokens": getattr(u, "completion_tokens", None),
                "latency_s": round(time.time() - t0, 3)}


def lane(memory_gib):
    """Concurrency for the card Colab assigned: client threads and the batch written to the store per step."""
    m = memory_gib or 0
    workers = 192 if m >= 70 else 128 if m >= 35 else 64 if m >= 20 else 32
    return {"workers": workers, "batch_size": 2 * workers}
