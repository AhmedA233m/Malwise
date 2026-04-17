import time
import requests

SERVER_URL = "http://0.0.0.0:8000"


def submit_file(file_path: str) -> int:
    with open(file_path, "rb") as f:
        files = {"file": f}
        response = requests.post(f"{SERVER_URL}/submit", files=files)

    response.raise_for_status()
    return response.json()["task_id"]


def wait_for_completion(task_id: int, poll_interval: int = 10):
    while True:
        response = requests.get(f"{SERVER_URL}/status/{task_id}")
        response.raise_for_status()

        status = response.json()["status"]

        if status == "completed":
            return True

        print(f"[INFO] Task {task_id} still running...")
        time.sleep(poll_interval)


def get_result(task_id: int):
    response = requests.get(f"{SERVER_URL}/result/{task_id}")
    response.raise_for_status()
    return response.json()


def run_dynamic_analysis(file_path: str):
    task_id = submit_file(file_path)
    print(f"[INFO] Submitted to CAPE server. Task ID: {task_id}")

    wait_for_completion(task_id)
    print("[INFO] Dynamic analysis completed. Fetching result...")

    return get_result(task_id)