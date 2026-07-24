# GPT-SIPS

LLM-based automated detection and repair of security vulnerabilities in Solidity smart contracts.

## Architecture

```
GPT-SIPS/
├── resources/
│   ├── config.py              # LLM API keys and endpoints
│   └── prompt.py              # Vulnerability-type prompts and fix templates
├── llm_processor/
│   ├── common.py              # Shared: thread pool, API request, response parser
│   ├── detect_vulnerabilities.py  # Detection pipeline
│   └── fix_vulnerabilities.py     # Fix pipeline
├── utils/
│   └── file_handler.py        # JSONL read/write with thread-safe locking
├── data_base/
│   ├── TSE/                   # TSE dataset
│   ├── SmartBug/              # SmartBug dataset
│   └── scsc/                  # SCSC dataset
└── tests/                     # Test scripts
```

## Environment

| Item | Version |
|------|---------|
| Python | 3.12+ |
| OS | Windows 11  |
| requests | 2.32+ |
| regex | 2024+ |

## Setup

### 1. Install dependencies

```bash
pip install requests regex
```

### 2. Configure LLM endpoints

Edit `resources/config.py` and fill in your API keys:

```python
model = {
    "GPT":       {"model": "gpt-4o",           "api_key": "sk-...", "api_url": "https://..."},
    "Claude":    {"model": "claude",           "api_key": "...",   "api_url": "https://..."},
    "DeepSeek":  {"model": "deepseek",         "api_key": "...", "api_url": "https://..."},
    "CodeLlama": {"model": "llama",            "api_key": "...",   "api_url": "https://..."},
}
```

### 2. Install dependencies

```bash
pip install requests regex
```

## Data Format

Input files are JSONL format under `data_base/{dataset}/`:


| Dataset | Path | Vulnerability Types |
|---------|------|-------------------|
| TSE | `data_base/TSE/` | TSE_Hard_Address, TSE_Overflow, TSE_Suicide, TSE_Greedy, TSE_Strict_Balance, Uncheck_ll_calls, Reentrancy |
| SmartBug | `data_base/SmartBug/` | Access_Control, Integer_Overflow_and_Underflow, Reentrancy, Uncheck_ll_calls |
| scsc | `data_base/scsc/` | Integer_Overflow_and_Underflow, Reentrancy, Transaction_Order_Dependence, Uncheck_ll_calls |

## Usage

### Detection (`detect_vulnerabilities.py`)

Send source code to LLMs and ask whether each vulnerability type is present.

```python
# In detect_vulnerabilities.py __main__:
DATA_SOURCE = 'scsc'                            # dataset
MODELS = ['GPT']                                # None = all models
VUL_TYPES = ['Transaction_Order_Dependence']     # None = all types
SAVE_PREFIX = 'test_'                           # '' for production
```

> Defaults to test mode (1 type × 1 model on the smallest dataset). Set `MODELS = None` and `VUL_TYPES = None` for full experiment.

Output saved to: `data_base/{dataset}/gpt_detect_result/{vul_type}_{model}.jsonl`

### Fix (`fix_vulnerabilities.py`)

Feed vulnerable code + fix templates to LLMs and collect patched code.

```python
# In fix_vulnerabilities.py __main__:
DATA_SOURCE = 'scsc'
MODELS = ['GPT']
VUL_TYPES = ['Transaction_Order_Dependence']
SAVE_PREFIX = 'test_'
WITH_TEMPLATE = False       # True = include fix templates in prompt
SPLIT_TEMPLATE = True       # Master switch for template splitting
```

#### Template Split Mode

When `SPLIT_TEMPLATE = True`, a subset of types use per-template processing (one request per fix template). This is limited to:

- **Data sources**: SmartBug, TSE
- **Vulnerability types**: Uncheck_ll_calls, Reentrancy, Access_Control

All other combinations use a single request with all templates (or no template) in one message.

Output saved to: `data_base/{dataset}/gpt_fix_result/` (or `gpt_fix_result_split/` for split mode, `gpt_fix_result_no_template/` for no-template mode).








