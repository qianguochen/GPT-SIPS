import os
import datetime
import json

from resources import config, prompt
from utils import file_handler
from llm_processor.common import thread_pool, send_chat_request, re_result


had_analyzed = {}
count_task = {}


def task(question, file_name, vulnerable_info, path, model):
    start_time = datetime.datetime.now()
    response = send_chat_request(question, model, role='system')
    end_time = datetime.datetime.now()
    delta = end_time - start_time
    try:
        response_json = response.json()
        result = response_json["choices"][0]["message"]["content"]
        filter_result = re_result(result)
        result_json = json.loads(filter_result)
        time = delta.total_seconds() * 1000
        prompt_tokens = response_json["usage"]["prompt_tokens"]
        completion_tokens = response_json["usage"]["completion_tokens"]
        result_line = {}
        result_line['name'] = file_name
        result_line['result'] = result_json['result']
        result_line['vulnerable_code_info'] = result_json['vulnerable_code_info']
        result_line['vulnerable_info'] = vulnerable_info
        result_line['time'] = time
        result_line['prompt_tokens'] = prompt_tokens
        result_line['completion_tokens'] = completion_tokens
        result_line['analyze'] = result_json['analyze']
        if result_json['result'].lower() == 'yes':
            print(result_line)
            file_handler.save_data(path, result_line)
        else:
            key = file_name
            if key not in count_task.keys():
                count_task[key] = 1
            else:
                count_task[key] += 1
            if count_task[key] < 15:
                task(question, file_name, vulnerable_info, path, model)
            else:
                file_handler.save_data(path, result_line)
    except Exception as e:
        print(e)
        print('------------------------------------')


def load_had_analyzed(path):
    had_analyzed.clear()
    if not os.path.exists(path):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'w') as f1:
            pass
    else:
        for method_info in file_handler.read_data(path):
            key = method_info['name']
            had_analyzed[key] = had_analyzed.get(key, 0) + 1


def read_un_analyzed(path, save_path, vulnerability_type, model):
    load_had_analyzed(save_path)
    for function_info in file_handler.read_data(path):
        file_name = function_info['file_name']
        if file_name in had_analyzed:
            continue
        source_code = function_info['source_code']
        vulnerable_info = function_info.get('vulnerable_info', {})
        message = f'{prompt.prompt_vulnerable_type[vulnerability_type]}{source_code}{prompt.prompt_answer}'
        thread_pool.submit(task, message, file_name, vulnerable_info, save_path, model)


if __name__ == '__main__':
    # data_source: 'scsc' | 'TSE' | 'SmartBug'
    DATA_SOURCE = 'scsc'
    # 设为 None 表示使用全部；设为列表表示只使用指定的
    MODELS = ['GPT']
    VUL_TYPES = ['Transaction_Order_Dependence']
    SAVE_PREFIX = 'test_'                    # 正式跑请改为 ''

    BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    models = config.model
    if MODELS is not None:
        models = {k: v for k, v in models.items() if k in MODELS}

    vul_types = list(prompt.VulnerabilityType)
    if VUL_TYPES is not None:
        vul_types = [v for v in vul_types if v in VUL_TYPES]

    for vul_type in vul_types:
        data_path = f'{BASE}\\data_base\\{DATA_SOURCE}\\{vul_type}_info.jsonl'
        if not os.path.exists(data_path):
            print(f"Skip {vul_type}: data file not found")
            continue

        for model_name, model in models.items():
            model_short = model['model'].split('-')[0]
            save_path = f'{BASE}\\data_base\\{DATA_SOURCE}\\gpt_detect_result\\{SAVE_PREFIX}{vul_type}_{model_short}.jsonl'
            print(f"Processing {vul_type} with {model_name} ({model['model']})")
            read_un_analyzed(data_path, save_path, vul_type, model)

    thread_pool.shutdown(wait=True)
