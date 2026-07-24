"""llm_processor 共享模块：线程池、API 请求、结果解析。"""

import os

if 'SSLKEYLOGFILE' in os.environ:
    del os.environ['SSLKEYLOGFILE']

import concurrent.futures
import sys
import requests
import regex as re

from resources import prompt

sys.setrecursionlimit(2000)
thread_pool = concurrent.futures.ThreadPoolExecutor(max_workers=10)


def send_chat_request(message, model, role='user'):
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {model['api_key']}"
    }
    data = {
        "messages": [
            {"role": "system", "content": prompt.prompt_system},
            {"role": role, "content": message}
        ],
        'model': model['model'],
        "temperature": 0.2
    }
    try:
        response = requests.post(model['api_url'], headers=headers, json=data)
        return response
    except Exception as e:
        print("try again send")
        print(e)


def re_result(result):
    result_patter = re.compile(r'(?P<gpt_result>\{.*\})', re.DOTALL)
    matches = result_patter.finditer(result)
    filter_result = ''
    for match in matches:
        filter_result = match.groupdict().get('gpt_result')
    return filter_result
