# URL Phishing Detection

This repository contains notebooks, data, and utilities for detecting phishing URLs using machine learning and deep learning approaches.

## Project Overview

The goal is to build models that classify URLs as phishing or benign using features extracted from URLs and optional deep models. The notebooks explore preprocessing, feature engineering, model training, and evaluation.

## Repository Structure

- `data/`
  - `final_dataset.csv` — full labeled dataset used for training/evaluation
  - `sampled_final_dataset.csv` — a smaller sampled dataset for quick experiments
- `utils/`
  - `utils.py` — helper functions used by the notebooks (feature extraction, preprocessing)
- Notebooks (top-level):
  - `url_phshing.ipynb`, `url_phshing4.ipynb`, `url_phshing (1).ipynb`, etc. — experiments and model training
- `deep/`
  - `url_phshing.ipynb` — experiments with deep learning models

## Key Notebooks

- `url_phshing.ipynb` — main workflow: data loading, feature extraction, baseline models
- `url_phshing4.ipynb` — additional experiments and model comparisons
- `deep/url_phshing.ipynb` — deep learning experiments (e.g., sequence models or embeddings)

## Quick Start

1. Create a Python virtual environment and install dependencies. Example:

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

2. If there's no `requirements.txt`, install common packages used by the notebooks:

```bash
pip install pandas scikit-learn matplotlib seaborn tensorflow jupyter
```

3. Open a notebook to run experiments:

```bash
jupyter notebook
```

Then open any of the `url_phshing*.ipynb` notebooks and run cells in order.

## Data Notes

- Datasets are CSV files in the `data/` directory. Inspect them with pandas:

```python
import pandas as pd
df = pd.read_csv('data/final_dataset.csv')
df.head()
```

## Utilities

- Use functions in `utils/utils.py` for common preprocessing and feature extraction. Import them in notebooks as:

```python
from utils.utils import <function_name>
```

## Recommendations

- Start with `sampled_final_dataset.csv` for fast iteration.
- Use the notebooks in `deep/` only after verifying basic features and baseline model performance.

## Contact

For questions or improvements, update the notebooks or open an issue in the repository.
