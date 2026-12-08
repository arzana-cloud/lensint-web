"""
Ekspor Model Lensint PyTorch ke ONNX INT8 Ringan (untuk Render Free 512 MB RAM)
=============================================================================
Mengonversi folder model PyTorch (`models/lensint-ai-detector/`) menjadi
`model_int8.onnx` (~93 MB) agar dapat berjalan menggunakan `onnxruntime`
tanpa perlu memasang PyTorch/Transformers di hosting hemat RAM.
"""

import argparse
from pathlib import Path
import torch
from transformers import AutoModelForImageClassification
from onnxruntime.quantization import QuantType, quantize_dynamic


def export_model_int8(model_dir: Path) -> Path:
    fp32_path = model_dir / "model_fp32_tmp.onnx"
    int8_path = model_dir / "model_int8.onnx"

    model = AutoModelForImageClassification.from_pretrained(model_dir)
    model.eval()

    dummy = torch.randn(1, 3, 224, 224, dtype=torch.float32)
    torch.onnx.export(
        model,
        (dummy,),
        str(fp32_path),
        input_names=["pixel_values"],
        output_names=["logits"],
        dynamic_axes={"pixel_values": {0: "batch"}, "logits": {0: "batch"}},
        opset_version=17,
        dynamo=False,
    )

    quantize_dynamic(
        model_input=str(fp32_path),
        model_output=str(int8_path),
        weight_type=QuantType.QInt8,
        op_types_to_quantize=["MatMul"],
    )

    if fp32_path.exists():
        fp32_path.unlink()

    size_mb = int8_path.stat().st_size / 1_000_000
    print(f"[Lensint ONNX] Berhasil ekspor {int8_path} ({size_mb:.2f} MB)")
    return int8_path


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Konversi model Lensint ke ONNX INT8")
    parser.add_argument(
        "--model-dir",
        type=str,
        default=str(Path(__file__).resolve().parent.parent / "models" / "lensint-ai-detector"),
    )
    args = parser.parse_args()
    export_model_int8(Path(args.model_dir))
