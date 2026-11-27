**MalAware**

**Objective:**

We are aiming to detect the files as Benign or Malware by learning its characteristics from the API calls it makes during its execution. Since we can't risk a malware file being run in our system we are using sandbox environment (virtual environment) so that it doesn't actually affect the system. We are mainly focusing on how static analysis and dynamic analysis of the file combined with deep learning can reliably detect malware, how efficiently it works on different types of datasets and also identify zero-day malware. We are studying on how much our model can identify new malwares even without training on that particular malware.

**Base Paper (what we understood):**

**"Efficient malware detection using NLP and deep learning model" — Umesh Gupta et al., Alexandria Engineering Journal (2025).**

The paper uses dynamic analysis to observe a malware sample in a sandbox and collect its kernel/API function calls. The first 50 function calls are selected and passed through a BERT tokenizer/model to convert each function call into a 768-dimensional vector embedding. This produces a 50 × 768 representation, which is flattened into 38,400 features. These features are given to a Multi-Layer Perceptron (MLP). The proposed MLP uses ReLU, Tanh, and LeakyReLU activation functions and produces a binary output using Sigmoid. Binary Cross Entropy is used as the loss function and Stochastic Gradient Descent (SGD) is used for training. The final dataset contained 1,793 samples, with an 80:20 train-test split.

The proposed MLP achieved 89.309% accuracy, compared with 83.885% for MLP with ReLU, 83.222% for MLP with Tanh, and 55.408% for the RNN. Its reported precision, recall and F1-score were 87.168%, 84.549% and 0.85885, respectively.

Individual Contribution

**Gaps we aim to cover:**

1. Malware Classification: Our base paper only classifies a file as benign or malware we are aiming to classify the type of malware as well for which we have found a new dataset and we are studying suitable sampling and data imbalance techniques for it.
2. Richer analysis: Combine static analysis with the paper's dynamic behavioural analysis to obtain information before and during execution.
3. Sandbox Evasion: Few malwares do not execute when they detect a virtual environment and we are actively researching about techniques to override the detection and correctly detect malwares.

**Individual Contribution**:  
**1\. Advitha: Dataset and Data Preprocessing

2\. Snehitha: Static and Dynamic Analysis

3\. Virinchi: Dataset and Data Preprocessing

4\. Yashwanth: Research and Base Paper Analysis

5\. Sreenidhi: NLP & Deep Learning model