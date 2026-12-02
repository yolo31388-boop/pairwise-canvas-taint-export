# pairwise-canvas-taint-export

## 领域

应用开发

## 主题

画布污染与导出回退

## 说明

资源按跨域属性加载、导出按独立实例、状态按能力预检。

## 目录

- `fullstack/__init__.py`
- `fullstack/canvastaint.py`：15 个待实现函数，当前全部抛出 `NotImplementedError`
- `tests/test_canvastaint.py`：15 个参数化用例
- `conftest.py`：把仓库根目录加入 `sys.path`

## 运行

```bash
python -m pytest -q
```

初始状态：15 个用例全部失败。
