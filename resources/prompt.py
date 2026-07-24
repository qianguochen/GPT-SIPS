from enum import StrEnum


class VulnerabilityType(StrEnum):
    Integer_Overflow_and_Underflow = "Integer_Overflow_and_Underflow"
    Reentrancy = 'Reentrancy'
    Transaction_Order_Dependence = "Transaction_Order_Dependence"
    TSE_Hard_Address = "TSE_Hard_Address"
    TSE_Overflow = "TSE_Overflow"
    TSE_Suicide = "TSE_Suicide"
    TSE_Greedy = "TSE_Greedy"
    TSE_Strict_Balance = "TSE_Strict_Balance"
    Uncheck_ll_calls = "Uncheck_ll_calls"
    Access_Control = "Access_Control"


prompt_system = "You are a smart contract security expert, skilled in remediating Solidity vulnerabilities through code refactoring and best practice implementation. "

prompt_start_fix = "You will be provided with source code, precise vulnerability locations, and detailed vulnerability type descriptions. You can mimic proposing solutions in the background five times and provide me with the most effective remediation approach. Only need one. Furthermore, please strictly adhere to the output format specified in the question;Current Audit Task:"

prompt_vulnerable_type = {

    "Integer_Overflow_and_Underflow": "Arithmetic overflow and underflow vulnerabilities occur when a contract performs math operations on integers that exceed the data type's limits (e.g., a uint8 exceeding 255 and wrapping to 0). In older Solidity versions, this allows attackers to manipulate balances or logic by forcing numbers to wrap around unexpectedly, potentially causing financial losses or contract failure. Please ignore the impact of Solidity compiler versions 0.8.0 and above on the source code.Based on the above definition of vulnerabilities and technical characteristics, please conduct a static analysis of the following smart contract source code to determine whether it contains such security flaws.The source code is as follows:",
    "Reentrancy": "Reentrancy vulnerability occurs when a contract makes an external call before updating its internal state variables. An attacker can exploit this by using a malicious contract's fallback function triggered during ETH transfer to re-enter the same function. Since the contract's state has not been correctly updated, the withdrawal logic can be executed repeatedly, allowing the attacker to drain funds. The core issue is the violation of the Checks-Effects-Interactions pattern.Based on the above definition of vulnerabilities and technical characteristics, please conduct a static analysis of the following smart contract source code to determine whether it contains such security flaws.The source code is as follows:",
    "Transaction_Order_Dependence": "Transaction Order Dependence (TOD) vulnerability, also known as front-running, occurs when a contract's logic depends on the order of transactions. Attackers can observe pending transactions in the mempool and submit competing transactions with higher gas prices to be executed first, exploiting predictable state changes for profit.Based on the above definition of vulnerabilities and technical characteristics, please conduct a static analysis of the following smart contract source code to determine whether it contains such security flaws.The source code is as follows:",
    "TSE_Hard_Address": "Many developers statically embed specific address values directly into smart contracts. These addresses are frequently designated as deployment targets for new contract instances. However, hard-coding such addresses compromises code modularity and reusability, hinders adaptability across different deployment environments, and introduces potential security vulnerabilities—particularly in cases where address assumptions become invalid due to environmental changes or upgrades.Based on the above definition of vulnerabilities and technical characteristics, please conduct a static analysis of the following smart contract source code to determine whether it contains such security flaws.The source code is as follows:",
    "TSE_Overflow": "Solidity supports multiple integer types, each defined by a specific data width. For instance, the smallest unsigned integer type is uint8, which can represent values ranging from 0 to 255. However, Solidity does not automatically trigger exceptions in the event of integer overflows. In practice, developers often assign values within loop structures. If a variable is initialized with an inappropriate integer type only inside the loop, overflow issues may arise. In more severe scenarios, such vulnerabilities can lead to program crashes or unexpected behavior.Based on the above definition of vulnerabilities and technical characteristics, please conduct a static analysis of the following smart contract source code to determine whether it contains such security flaws.Only consider the internal part of the loop control statements.The source code is as follows:",
    "TSE_Suicide": "In smart contracts, ‘the absence of a contract termination method’ usually refers to the lack of a mechanism within the contract that can permanently halt the contract’s functionality. This mechanism is often called an emergency stop (Emergency Stop) or a circuit breaker mechanism. Without this feature, when the contract detects a serious vulnerability or is subjected to an attack, the project owner is unable to stop the contract’s deposit, withdrawal, or other critical operations, resulting in continuous loss of funds.Based on the above definition of vulnerabilities and technical characteristics, please conduct a static analysis of the following smart contract source code to determine whether it contains such security flaws.The source code is as follows:",
    "TSE_Greedy": "Greedy contract vulnerability refers to contracts designed to receive ether but lacking any mechanism to withdraw or transfer the accumulated funds. All ether sent to the contract becomes permanently locked within the contract address, creating an irreversible fund lock-up scenario where the contract acts as a black hole, accepting ether indefinitely but never releasing it.Based on the above definition of vulnerabilities and technical characteristics, please conduct a static analysis of the following smart contract source code to determine whether it contains such security flaws.The source code is as follows:",
    "TSE_Strict_Balance": "Strict equality comparison on contract balance vulnerability occurs when developers use `this.balance == value` as a condition for critical logic execution. Since contract balance is an externally influenceable variable that anyone can alter by sending ether, attackers can manipulate the balance to meet exact equality conditions, triggering unintended code paths or bypassing access controls.Based on the above definition of vulnerabilities and technical characteristics, please conduct a static analysis of the following smart contract source code to determine whether it contains such security flaws.The source code is as follows:",
    "Uncheck_ll_calls": "Unchecked low-level call return values vulnerability occurs when low-level functions such as call, callcode, delegatecall, and send encounter an error. Instead of reverting, they return a boolean false and allow subsequent code to continue executing. Developers who fail to check these return values may let the contract continue in an inconsistent or unexpected state, potentially compromising the contract's logic and fund safety.Based on the above definition of vulnerabilities and technical characteristics, please conduct a static analysis of the following smart contract source code to determine whether it contains such security flaws.The source code is as follows:",
    "Access_Control": "Access Control vulnerability occurs when a contract fails to properly restrict who can execute sensitive functions such as withdrawing funds, minting tokens, or changing ownership. If critical functions are left unprotected without proper authorization checks, any external user can call them and gain unauthorized access to privileged operations. The core issue is the lack of proper authorization mechanisms, allowing attackers to exploit unprotected functions to take control of the contract, drain funds, or manipulate critical logic.Based on the above definition of vulnerabilities and technical characteristics, please conduct a static analysis of the following smart contract source code to determine whether it contains such security flaws.The source code is as follows:",
}

prompt_TSE_vulnerable_description = {
    "TSE_Hard_Address": "**Vulnerability Type Description:** Hardcoded address vulnerability. This occurs when developers embed specific Ethereum addresses directly into the contract code as literals, often used as targets for contract creation, privileged operations, or critical interactions. Hardcoding addresses severely reduces code flexibility and reusability, making the contract essentially a one-time deployment that cannot adapt to changing requirements or environments. More critically, it introduces significant security risks: if the hardcoded address becomes compromised, becomes obsolete, or was maliciously chosen during deployment, there is no mechanism to update or replace it without deploying an entirely new contract. This lack of upgradeability can lead to permanent fund loss, irreversible reliance on malicious contracts, or inability to respond to discovered vulnerabilities in the referenced address.",
    "TSE_Overflow": "**Vulnerability Type Description:** Mismatched type assignment vulnerability. This occurs when developers assign values between different integer types without proper bounds checking, particularly when a larger-range value is assigned to a smaller-range type (e.g., assigning a `uint256` value to a `uint8` variable). Solidity does **not** automatically revert or throw exceptions when such assignments cause truncation or overflow; instead, it performs silent truncation of higher-order bits. This becomes especially dangerous in contexts like loop counters or state variables where the assigned value's range is influenced by external factors or user inputs, making the final range unpredictable. The consequences can range from incorrect loop execution (causing denial of service) to more severe logical errors where variables hold unexpected values, potentially breaking contract invariants and enabling exploitable conditions.",
    "TSE_Suicide": "**Vulnerability Type Description:** Missing contract termination mechanism vulnerability. This occurs when a contract lacks a self-destruct or pause function that allows the owner to halt the contract in response to an attack. Once a vulnerability is exploited on the blockchain, the contract cannot be modified or stopped externally, enabling attackers to continuously drain funds without interruption. Implementing a termination function (e.g., `selfdestruct`) provides a failsafe that, when triggered by the owner, immediately stops contract execution and minimizes financial losses. Without such a mechanism, any discovered vulnerability becomes permanently exploitable.",
    "TSE_Greedy": "Vulnerability Type Description: Greedy contract vulnerability. This occurs when a contract is designed to receive ether but lacks any mechanism to withdraw or transfer the accumulated funds out of the contract. As a result, all ether sent to the contract becomes permanently locked within the contract address, with no functions available for users or owners to retrieve them. This creates an irreversible fund lock-up scenario where the contract acts as a black hole, accepting ether indefinitely but never releasing it, effectively rendering the funds inaccessible and lost.",
    "TSE_Strict_Balance": "Vulnerability Type Description: Strict equality comparison on contract balance vulnerability. This occurs when developers use `this.balance == value` as a condition for critical logic execution. Since `this.balance` represents the current ether balance of the contract, it is an externally influenceable variable that anyone can alter by sending ether to the contract, either through normal transactions or forced sends via `selfdestruct`. Attackers can manipulate the contract's balance to meet the exact equality condition, triggering unintended code paths, bypassing access controls, or disrupting expected contract behavior. This vulnerability stems from treating a dynamic, user-influenced value as a reliable state variable for precise conditional checks.",
    "Uncheck_ll_calls": "Vulnerability Type Description: Unchecked low-level call return values vulnerability. In Solidity, certain low-level functions such as `call`, `callcode`, `delegatecall`, and `send` do not propagate exceptions to the calling context when they encounter an error. Instead of reverting the entire transaction, they return a boolean `false` value and allow subsequent code to continue executing. Developers who assume these calls will always succeed and fail to check the return values may inadvertently let the contract continue execution in an inconsistent or unexpected state. This can lead to critical failures where operations proceed despite external calls failing, potentially compromising the contract's logic and fund safety.",
    "Reentrancy": "Vulnerability Type Description: Reentrancy vulnerability. This occurs when the contract makes an external call (e.g., `address.call{value: ...}("")`) before updating its internal state variables (such as user balances). An attacker can exploit this by using a malicious contract's `fallback` or `receive` function triggered during the ETH transfer to re-enter the same function of the original contract. Since the contract's state has not been correctly updated yet, the withdrawal logic can be executed repeatedly, allowing the attacker to drain funds. The core issue is the **violation of the 'Checks-Effects-Interactions' pattern, which leaves the contract in an inconsistent state and unable to complete execution properly.",
    "Access_Control": "**Vulnerability Type Description:** Access Control Vulnerability. This occurs when a contract fails to properly restrict who can execute certain sensitive functions, such as withdrawing funds, minting tokens, or changing ownership. If critical functions are left unprotected (e.g., missing `onlyOwner` modifiers or improper permission checks), any external user can call them and gain unauthorized access to privileged operations or private data. The core issue is the **lack of proper authorization mechanisms, allowing attackers to exploit unprotected functions to take control of the contract, drain funds, or manipulate critical logic.**",
    "Integer_Overflow_and_Underflow": "Vulnerability Type Description: Arithmetic Overflow/Underflow. This occurs when a contract performs math operations on integers that go beyond the data type's limits (e.g., a uint8 exceeding 255 and resetting to 0). In older Solidity versions, this allowed attackers to manipulate balances or logic by forcing numbers to wrap around unexpectedly. The core issue is the lack of proper validation or safe math libraries, enabling attackers to alter numerical values and cause financial losses or contract failure.",
    "Transaction_Order_Dependence": "Vulnerability Type Description: Transaction Order Dependence (TOD) vulnerability, also known as front-running. This occurs when a contract's logic depends on the order of transactions, allowing attackers to observe pending transactions and front-run them with their own. By monitoring the mempool, attackers can submit competing transactions with higher gas prices to be executed first, exploiting predictable state changes for profit."
}

prompt_TSE_vulnerable_fix_template = {
    "Reentrancy": {
        "fixTemplates": [
            {
                "id": "FT-1.1",
                "name": "Replace message call with send/transfer",
                "vulnerablePattern": "address.call.value(ethers)()",
                "securePattern": "address.transfer(ethers) or address.send(ethers)",
                "description": "Replace low-level .call.value() with .transfer() or .send() to limit gas to 2300 and prevent reentrancy attacks"
            },
            {
                "id": "FT-1.2",
                "name": "Move state changes before external calls",
                "vulnerablePattern": "External call first, then state updates",
                "securePattern": "State updates first, then external calls",
                "description": "Apply Checks-Effects-Interactions pattern by moving all state changes before any external calls to prevent reentrancy"
            }
        ]
    },
    "Uncheck_ll_calls": {
        "fixTemplates": [
            {
                "id": "FT-2.1",
                "name": "Add return value check",
                "vulnerablePattern": "address.external_calls(ethers);",
                "securePattern": "if(!address.external_calls(ethers)) { throw; }",
                "description": "Check the return value of low-level external calls. Unlike high-level functions that revert on failure, low-level calls return false without throwing an exception, allowing the contract to continue execution in an inconsistent state."
            },
            {
                "id": "FT-2.2",
                "name": "Replace external call function",
                "vulnerablePattern": "address.external_calls(ethers);",
                "securePattern": "address.transfer(ethers);",
                "description": "Replace low-level external calls with transfer() which automatically reverts on failure and limits gas to 2300, preventing both unhandled failures and reentrancy attacks."
            }
        ]
    },
    "TSE_Greedy": {
        "fixTemplates": [
            {
                "id": "FT-5",
                "name": "Implement self-destruct function for fund recovery",
                "vulnerablePattern": "Contract lacks any mechanism to withdraw or recover funds",
                "securePattern": "function kill() public onlyOwner { selfdestruct(owner); }",
                "description": "Add a self-destruct function protected by proper access control that allows the contract owner to terminate the contract and transfer all remaining funds to a designated address. This provides an emergency stop mechanism in case of vulnerability discovery or contract migration needs."
            }
        ]
    },
    "TSE_Strict_Balance": {
        "fixTemplates": [
            {
                "id": "FT-6",
                "name": "Use balance range check instead of strict equality",
                "vulnerablePattern": "require(this.balance == value);",
                "securePattern": "require(this.balance >= value && this.balance < value + delta);",
                "description": "Replace strict equality checks on contract balance with range-based checks. Contract balance (this.balance) is an externally influenceable variable that anyone can alter by sending ether through normal transactions or forced sends via selfdestruct. Using a range check prevents attackers from manipulating the balance to meet exact equality conditions and bypass contract logic."
            }
        ]
    },
    "TSE_Suicide": {
        "fixTemplates": [
            {
                "id": "FT-9",
                "name": "Add contract termination mechanism",
                "vulnerablePattern": "Contract lacks any emergency stop or self-destruct function",
                "securePattern": "function terminate() public onlyOwner { require(this.balance == 0); selfdestruct(owner); }",
                "description": "Implement a termination function (selfdestruct) protected by access control that allows the contract owner to kill the contract when a vulnerability is discovered. Once a contract is deployed on the blockchain, it cannot be modified or stopped externally. Without a termination mechanism, attackers can continuously exploit any discovered vulnerability and drain funds repeatedly. Adding a self-destruct function provides an emergency failsafe that immediately stops contract execution and transfers remaining funds to a safe address, minimizing financial losses."
            }
        ]
    },
    "TSE_Overflow": {
        "fixTemplates": [
            {
                "id": "FT-7",
                "name": "Use maximum-range data types by default",
                "vulnerablePattern": "for(uint8 i = 0; i < val; i++)",
                "securePattern": "for(uint256 i = 0; i < val; i++) or for(uint i = 0; i < val; i++)",
                "description": "Always use uint256 (or its alias uint) for loop counters and general-purpose integer variables instead of smaller types like uint8, uint16, or uint32. Smaller types can overflow unexpectedly if the loop counter exceeds their maximum value, leading to infinite loops or denial of service. uint256 provides the maximum range (0 to 2^256-1) and is gas-optimized by the EVM."
            }
        ]
    },
    "TSE_Hard_Address": {
        "fixTemplates": [
            {
                "id": "FT-8",
                "name": "Use function parameters to initialize address variables",
                "vulnerablePattern": "function method() { ...0xeeeeeee...; }",
                "securePattern": "function method(address param0) { ...param0...; }",
                "description": "Replace hardcoded address literals within function bodies with function parameters. Hardcoding addresses reduces contract flexibility, makes contracts non-upgradable, and introduces security risks if the hardcoded address becomes compromised or obsolete. Passing addresses as parameters allows the same contract logic to be reused with different addresses and enables better testing and deployment flexibility."
            }
        ]
    },
    "Integer_Overflow_and_Underflow": {
        "fixTemplates": [
            {
                "id": "FT-3.1",
                "name": "Validate Arithmetic Operation Results",
                "vulnerablePattern": "a = b + c;",
                "securePattern": "// Addition\na += b;\nrequire(a >= b || a >= c);>= b);",
                "description": "Add necessary validation checks before performing arithmetic operations to prevent integer overflow/underflow. Addition operations must verify that the result is not less than either addend; compound assignment operators must follow the same validation principles. These validations are especially important in Solidity versions below 0.8.0 to effectively prevent fund loss and logic errors caused by arithmetic overflow."
            },
            {
                "id": "FT-3.2",
                "name": "Validate Arithmetic Operation Results",
                "vulnerablePattern": "a = b - c;",
                "securePattern": "// Subtraction\nrequire(b >= c);\na = b - c; ",
                "description": "Add necessary validation checks before performing arithmetic operations to prevent integer overflow/underflow. subtraction operations must verify that the minuend is not less than the subtrahend; compound assignment operators must follow the same validation principles. These validations are especially important in Solidity versions below 0.8.0 to effectively prevent fund loss and logic errors caused by arithmetic overflow."
            },
            {
                "id": "FT-3.3",
                "name": "Validate Arithmetic Operation Results",
                "vulnerablePattern": "a = b * c;",
                "securePattern": "// Multiplication\na = b * c;\nrequire(c == a / b);",
                "description": "Add necessary validation checks before performing arithmetic operations to prevent integer overflow/underflow. multiplication operations must verify the correctness of division results; compound assignment operators must follow the same validation principles. These validations are especially important in Solidity versions below 0.8.0 to effectively prevent fund loss and logic errors caused by arithmetic overflow."
            },
            {
                "id": "FT-3.4",
                "name": "Validate Arithmetic Operation Results",
                "vulnerablePattern": "a += b;",
                "securePattern": "// Addition assignment\na += b;\nrequire(a >= b);",
                "description": "Add necessary validation checks before performing arithmetic operations to prevent integer overflow/underflow. Addition operations must verify that the result is not less than either addend; compound assignment operators must follow the same validation principles. These validations are especially important in Solidity versions below 0.8.0 to effectively prevent fund loss and logic errors caused by arithmetic overflow."
            },
            {
                "id": "FT-3.5",
                "name": "Validate Arithmetic Operation Results",
                "vulnerablePattern": "a -= b;",
                "securePattern": "Subtraction assignment\nrequire(a >= b);\na -= b;",
                "description": "Add necessary validation checks before performing arithmetic operations to prevent integer overflow/underflow. subtraction operations must verify that the minuend is not less than the subtrahend;compound assignment operators must follow the same validation principles. These validations are especially important in Solidity versions below 0.8.0 to effectively prevent fund loss and logic errors caused by arithmetic overflow."
            },
            {
                "id": "FT-3.6",
                "name": "Validate Arithmetic Operation Results",
                "vulnerablePattern": "a *= b;",
                "securePattern": "// Multiplication assignment\nuint tmp = a;\n a *= b; \nrequire(b == a / tmp);",
                "description": "Add necessary validation checks before performing arithmetic operations to prevent integer overflow/underflow. multiplication operations must verify the correctness of division results; compound assignment operators must follow the same validation principles. These validations are especially important in Solidity versions below 0.8.0 to effectively prevent fund loss and logic errors caused by arithmetic overflow."
            }
        ]
    },
    "Access_Control": {
        "fixTemplates": [
            {
                "id": "FT-4.1",
                "name": "Replace tx.origin with msg.sender for Authentication",
                "vulnerablePattern": "tx.origin == owner",
                "securePattern": "msg.sender == owner",
                "description": "Replace tx.origin with msg.sender for identity verification. Using tx.origin for authentication is dangerous as it can lead to phishing attacks where a malicious contract calls your contract, making tx.origin refer to the original external account while the actual caller (msg.sender) is the malicious contract. This can trick the contract into executing privileged operations on behalf of an unwitting user."
            },
            {
                "id": "FT-4.2",
                "name": "Fix Incorrect Constructor Names",
                "vulnerablePattern": "function ContractName() { ... }  // Function with same name as contract (pre-Solidity 0.4.22)",
                "securePattern": "constructor() { ... }",
                "description": "Replace functions that share the same name as the contract with the proper constructor keyword. In older Solidity versions, constructors were defined as functions matching the contract name, which could accidentally become regular, callable functions if the contract name was changed or if there were typos. This could allow any user to call what was intended to be a one-time initialization function, potentially taking ownership or modifying critical contract parameters."
            },
            {
                "id": "FT-4.3",
                "name": "Add Missing Access Control Statements",
                "vulnerablePattern": "function sensitiveAction() { ... }  // No access control",
                "securePattern": "function sensitiveAction() { \n    require(msg.sender == contractOwner);\n    // Authority-sensitive statements\n}",
                "description": "Add explicit access control checks before executing sensitive operations. Without proper access modifiers like onlyOwner or explicit require statements, any user can call functions that should be restricted to administrators or specific roles. Always validate that the caller has the necessary permissions before allowing state changes, fund withdrawals, or privileged operations."
            }
        ]
    },
    "Transaction_Order_Dependence": {
        "fixTemplates": [
            {
                "id": "FT-5.1",
                "name": "Use Block Height for Time Restrictions",
                "vulnerablePattern": "function redeem() { require(now <= endTime); redeemTokens(); }",
                "securePattern": "function redeem() { require(block.number <= endBlock); redeemTokens(); }",
                "description": "Replace timestamp-based time restrictions with block height to ensure immutable and manipulation-resistant execution."
            },
            {
                "id": "FT-5.2",
                "name": "Commit-Reveal Scheme",
                "vulnerablePattern": "function bid() payable { highestBidder = msg.sender; highestBid = msg.value; }",
                "securePattern": "function commit(bytes32 hash) { commits[msg.sender] = hash; }\nfunction reveal(uint value, uint nonce) { require(keccak256(value, nonce) == commits[msg.sender]); processBid(value); }",
                "description": "Use commit-reveal pattern to hide actual values until after commitment phase."
            },
            {
                "id": "FT-5.3",
                "name": "Use Submarine Sends",
                "vulnerablePattern": "function claimPrize() { if(block.number <= deadline) pay(msg.sender); }",
                "securePattern": "function claimPrize(uint nonce) { bytes32 secret = keccak256(nonce, msg.sender); require(!used[secret]); used[secret]=true; processClaim(); }",
                "description": "Hide transaction details using secrets revealed in subsequent transactions."
            },
            {
                "id": "FT-5.4",
                "name": "Set Transaction Deadlines",
                "vulnerablePattern": "function swap(uint amount) { executeSwap(msg.sender, amount); }",
                "securePattern": "function swap(uint amount, uint deadline) { require(block.timestamp <= deadline); executeSwap(msg.sender, amount); }",
                "description": "Add deadlines to limit front-running window and ensure transaction validity."
            }

        ]
    }

}

prompt_answer = '\nGiven the following smart contract code, answer the questions below ' \
                'and organize the result in a json format like {"result":"Yes","analyze":"...","vulnerable_code_info":[{"function":"...","vulnerable_code":"..."}]}' \
                'or {"result":"no",analyze:"nothing","vulnerable_code_info":[]} '

prompt_answer_fix = '''Task: Fix the identified vulnerability based on the provided materials. Task: Fix the identified vulnerability based on the provided materials.And do not repeat or quote the content of the user's question.You must only return the output in JSON format, and do not include any other content.The JSON must follow this exact format:{"fixedCodeSnippet": "...","remediationSummary": "..."} - fixedCodeSnippet: The complete fixed code snippet that addresses the vulnerability - remediationSummary: A brief explanation of what vulnerability was fixed and how'''
