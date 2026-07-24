import os
import datetime
import json
import threading

from resources import config, prompt
from utils import file_handler
from llm_processor.common import thread_pool, send_chat_request, re_result


lock = threading.Lock()
fail_dict = {}
had_analyzed = []
count_task = {}


def task(question, file_name, vulnerable_info, path, model, fix_template_id=''):
    model_name = model['model']
    response = None
    start_time = datetime.datetime.now()
    try:
        response = send_chat_request(question, model)
        end_time = datetime.datetime.now()
        delta = end_time - start_time
        response_json = response.json()
        result = response_json["choices"][0]["message"]["content"]
        filter_result = re_result(result)
        result_json = json.loads(filter_result)

        time = delta.total_seconds() * 1000
        prompt_tokens = response_json["usage"]["prompt_tokens"]
        completion_tokens = response_json["usage"]["completion_tokens"]
        result_line = {}
        result_line['name'] = file_name
        result_line['vulnerable_info'] = vulnerable_info
        result_line['fix_template_id'] = fix_template_id
        result_line['fixed_code_snippet'] = result_json['fixedCodeSnippet']
        print(result_json['fixedCodeSnippet'])
        result_line['remediation_summary'] = result_json['remediationSummary']
        result_line['time'] = time
        result_line['prompt_tokens'] = prompt_tokens
        result_line['completion_tokens'] = completion_tokens
        file_handler.save_data(path, result_line)

    except Exception as e:
        print(f"[{model_name}] 处理 {file_name} 失败:", str(e)[:200])
        try:
            print(response.text[:500])
        except Exception:
            pass
        print('------------------------------------')
        with lock:
            if model_name not in fail_dict:
                fail_dict[model_name] = []
            fail_dict[model_name].append({
                'file_name': file_name,
                'vulnerable_info': vulnerable_info,
                'fix_template_id': fix_template_id,
                'error': str(e)[:200]
            })


def load_had_analyzed(path):
    had_analyzed.clear()
    if not os.path.exists(path):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'w') as f1:
            pass
    else:
        for item in file_handler.read_data(path):
            vulnerable_info = item['vulnerable_info']
            vulnerable_info['file_name'] = item['name']
            fix_template_id = item.get('fix_template_id', '')
            had_analyzed.append({'vulnerable_info': vulnerable_info, 'fix_template_id': fix_template_id})


def read_un_analyzed(path, save_path, vulnerability_type, with_template, model, split_template=False):
    had_analyzed.clear()
    count_task[model['model']] = 0
    load_had_analyzed(save_path)
    data = file_handler.read_data(path)
    for item in data:
        file_name = item['file_name']
        vulnerable_info = item['vulnerable_info']
        vulnerable_info['file_name'] = file_name

        if with_template and split_template:
            templates = prompt.prompt_TSE_vulnerable_fix_template[vulnerability_type]["fixTemplates"]

            if vulnerability_type == "Access_Control":
                template_id = item.get('fix_template', '')
                matched = [t for t in templates if t['id'] == template_id]
                if matched:
                    template_list = matched
                else:
                    try:
                        idx = int(template_id.rsplit('.', 1)[-1]) - 1
                        if 0 <= idx < len(templates):
                            template_list = [templates[idx]]
                        else:
                            print(f"Warning: template index {idx} out of range for id={template_id}, skip {file_name}")
                            continue
                    except (ValueError, IndexError):
                        print(f"Warning: no matching template for id={template_id}, skip {file_name}")
                        continue
            else:
                template_list = templates

            for template in template_list:
                fix_template_id = template['id']

                vi_check = {'vulnerable_info': vulnerable_info, 'fix_template_id': fix_template_id}
                if vi_check in had_analyzed:
                    continue

                message = f'{prompt.prompt_start_fix}\nSource Code:{item['source_code']}\nVulnerability Location Info:{json.dumps(item['vulnerable_info'])}\nApply the appropriate fix template(s) from below:{json.dumps(template)}\nNote that during the repair process, the addition operation should be verified after the calculation.\nVulnerability Type Description:{prompt.prompt_TSE_vulnerable_description[vulnerability_type]}\n{prompt.prompt_answer_fix}'

                thread_pool.submit(task, message, file_name, item['vulnerable_info'], save_path, model, fix_template_id)
        else:
            fix_template_id = ''
            vi_check = {'vulnerable_info': vulnerable_info, 'fix_template_id': fix_template_id}
            if vi_check in had_analyzed:
                continue

            if with_template:
                message = f'{prompt.prompt_start_fix}\nSource Code:{item['source_code']}\nVulnerability Location Info:{json.dumps(item['vulnerable_info'])}\nApply the appropriate fix template(s) from below:{json.dumps(prompt.prompt_TSE_vulnerable_fix_template[vulnerability_type])}\nNote that during the repair process, the addition operation should be verified after the calculation.\nVulnerability Type Description:{prompt.prompt_TSE_vulnerable_description[vulnerability_type]}\n{prompt.prompt_answer_fix}'
            else:
                message = f'{prompt.prompt_start_fix}\nSource Code:{item['source_code']}\nVulnerability Location Info:{json.dumps(item['vulnerable_info'])}\nVulnerability Type Description:{prompt.prompt_TSE_vulnerable_description[vulnerability_type]}\n{prompt.prompt_answer_fix}'

            thread_pool.submit(task, message, file_name, item['vulnerable_info'], save_path, model, fix_template_id)


if __name__ == '__main__':
    # data_source: 'scsc' | 'TSE' | 'SmartBug'
    DATA_SOURCE = 'SmartBug'
    # 设为 None 表示使用全部；设为列表表示只使用指定的
    MODELS = ['GPT']
    VUL_TYPES = ['Access_Control']
    SAVE_PREFIX = 'test_'                           # 测试用 'test_'
    WITH_TEMPLATE = True
    SPLIT_TEMPLATE = True                        # 拆分模板总开关，False 时强制不拆分
    # 拆分仅在 SmartBug/TSE 的 Uncheck_ll_calls/Reentrancy/Access_Control 生效
    SPLIT_TYPES = {'Uncheck_ll_calls', 'Reentrancy', 'Access_Control'}
    SPLIT_SOURCES = {'SmartBug', 'TSE'}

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

        is_split = SPLIT_TEMPLATE and DATA_SOURCE in SPLIT_SOURCES and vul_type in SPLIT_TYPES

        for model_name, model in models.items():
            model_short = model['model'].split('-')[0]
            if is_split:
                result_dir = 'gpt_fix_result_split'
            else:
                result_dir = 'gpt_fix_result' if WITH_TEMPLATE else 'gpt_fix_result_no_template'
            save_path = f'{BASE}\\data_base\\{DATA_SOURCE}\\{result_dir}\\{SAVE_PREFIX}{vul_type}_{model_short}.jsonl'
            print(f"Processing {vul_type} with {model_name} ({model['model']})")
            read_un_analyzed(data_path, save_path, vul_type, WITH_TEMPLATE, model, is_split)

    thread_pool.shutdown(wait=True)
