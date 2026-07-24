import os
import json
import threading
from pathlib import Path

lock = threading.Lock()


def init_file(path):
    with open(path, "w") as f:
        pass


def save_data(path, data):
    if not os.path.exists(path):
        with open(path, "w") as f:
            pass
    with open(path, 'a', encoding='utf-8') as f:
        try:
            lock.acquire()
            if isinstance(data,list) and len(data)>=1:
                for item in data:
                    write_line = json.dumps(item)
                    f.write(write_line + '\n')
            else:
                write_line = json.dumps(data)
                f.write(write_line + '\n')
        finally:
            lock.release()


def read_data(path):
    if not os.path.exists(path):
        with open(path, "w") as f:
            pass
    with open(path, 'r', encoding='utf-8') as f:
        if path.endswith('.json'):
            data = json.load(f)
            return data
        elif path.endswith('.jsonl'):
            data = []
            for item in f.readlines():
                data.append(json.loads(item))
            return data
        elif path.endswith('.sol'):
            return f.readlines()
    return None


def extract_dir(folder_path, file_suffix):
    file_info_list = []
    for root, dirs, files in os.walk(folder_path):
        for file in files:
            absolute_path = os.path.join(root, file)
            file_info = {}
            if file.endswith(file_suffix):
                # print(f'文件名：{file}，绝对路径：{absolute_path}')
                file_info[file] = absolute_path
                file_info_list.append(file_info)
    absolute_path = Path(folder_path)
    last_folder_name = absolute_path.name
    return file_info_list, last_folder_name + '.jsonl'


def get_file_name(file_path):
    path = Path(file_path)
    return path.name


def has_duplicate_lines(input_file, output_file):
    """
       移除 JSONL 文件中的重复行（基于字符串对比）

       Args:
           input_file: 输入文件路径
           output_file: 输出文件路径
       """
    seen_lines = set()
    duplicates_count = 0

    with open(input_file, 'r', encoding='utf-8') as infile, \
            open(output_file, 'w', encoding='utf-8') as outfile:

        for line in infile:
            # 去除行尾换行符进行对比
            line_content = line.rstrip('\n')

            # 跳过空行
            if not line_content:
                continue

            # 检查是否已经见过这行
            if line_content not in seen_lines:
                seen_lines.add(line_content)
                # outfile.write(line)  # 写入原始行（包含换行符）
            else:
                duplicates_count += 1

    print(f"处理完成！")
    print(f"发现重复行: {duplicates_count}")
    print(f"保留唯一行: {len(seen_lines)}")

