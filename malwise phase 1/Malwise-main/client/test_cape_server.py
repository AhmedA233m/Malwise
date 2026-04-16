import json
import time
from pathlib import Path

import requests

# CHANGE THIS
SERVER_URL = "http://127.0.0.1:8000"

# CHANGE THIS
TEST_FILE = "/media/cape/01DCC0B4D6866350/Users/Hp/Desktop/University/Malwise-FYP/Malwise/data/raw/static_dataset/malware/VirusShare_0a0c9445a338aa1f490f9ce910f22303"


def submit_file(file_path: str) -> int:
    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(f"File not found: {file_path}")

    with open(path, "rb") as f:
        files = {"file": (path.name, f, "application/octet-stream")}
        response = requests.post(f"{SERVER_URL}/submit", files=files)

    if not response.ok:
        print("[SUBMIT ERROR STATUS CODE]")
        print(response.status_code)
        print("[SUBMIT ERROR BODY]")
        print(response.text)
        response.raise_for_status()

    data = response.json()

    print("[SUBMIT RESPONSE]")
    print(json.dumps(data, indent=4))

    if "task_id" not in data:
        raise RuntimeError(f"No task_id returned by server: {data}")

    return int(data["task_id"])


def wait_for_completion(task_id: int, poll_interval: int = 10, max_wait: int = 1800):
    waited = 0

    while waited < max_wait:
        response = requests.get(f"{SERVER_URL}/status/{task_id}")
        response.raise_for_status()
        data = response.json()

        status = data.get("status", "unknown")
        print(f"[STATUS] task_id={task_id} status={status} waited={waited}s")

        if status == "completed":
            return True

        time.sleep(poll_interval)
        waited += poll_interval

    raise TimeoutError(f"Task {task_id} did not finish within {max_wait} seconds")


def get_result(task_id: int) -> dict:
    response = requests.get(f"{SERVER_URL}/result/{task_id}")
    if not response.ok:
        print("[RESULT ERROR STATUS CODE]")
        print(response.status_code)
        print("[RESULT ERROR BODY]")
        print(response.text)
        response.raise_for_status()

    data = response.json()

    print("[RESULT RESPONSE]")
    print(json.dumps(data, indent=4))

    return data


def save_result(task_id: int, result: dict):
    out_dir = Path("results")
    out_dir.mkdir(parents=True, exist_ok=True)

    out_path = out_dir / f"cape_server_test_task_{task_id}.json"
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=4)

    print(f"[SAVED] {out_path}")


def main():
    print("====================================")
    print("Testing Centralized CAPE Server")
    print("====================================")
    print(f"Server URL: {SERVER_URL}")
    print(f"Test file : {TEST_FILE}")
    print()

    task_id = submit_file(TEST_FILE)
    print(f"[INFO] Submitted successfully. Task ID: {task_id}\n")

    wait_for_completion(task_id)
    print(f"\n[INFO] Analysis completed for task_id={task_id}\n")

    result = get_result(task_id)
    save_result(task_id, result)

    print("\n====================================")
    print("CAPE SERVER TEST COMPLETE")
    print("====================================")


if __name__ == "__main__":
    main()