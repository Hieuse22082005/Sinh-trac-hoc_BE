import numpy as np
import torch
from network import CoreMobileFaceNet
from train import FaceDataset


def evaluate_far_frr(dataset_dir="dataset", weights_path="../weights/core_biometric_model.pth"):
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    model = CoreMobileFaceNet(embedding_dim=128).to(device)
    model.load_state_dict(torch.load(weights_path, map_location=device))
    model.eval()

    ds = FaceDataset(dataset_dir)
    embeddings = []
    with torch.no_grad():
        for tensor_np in ds.cached_tensors:
            t = torch.tensor(tensor_np, dtype=torch.float32).unsqueeze(0).to(device)
            emb = model(t).squeeze(0).cpu().numpy()
            embeddings.append(emb)

    embeddings = np.array(embeddings)
    labels = np.array(ds.labels)

    # Tính ma trận khoảng cách Cosine giữa toàn bộ các cặp ảnh: d = 1 - (V1 . V2)
    dist_matrix = 1.0 - (embeddings @ embeddings.T)

    genuine_dists, impostor_dists = [], []
    n = len(labels)
    for i in range(n):
        for j in range(i + 1, n):
            if labels[i] == labels[j]:
                genuine_dists.append(dist_matrix[i, j])
            else:
                impostor_dists.append(dist_matrix[i, j])

    genuine_dists = np.array(genuine_dists)
    impostor_dists = np.array(impostor_dists)

    print(f"\n{'Ngưỡng (Theta)':<15} | {'FAR (%)':<12} | {'FRR (%)':<12}")
    print("-" * 45)
    best_diff, best_th = 100.0, 0.40
    for th in np.arange(0.15, 0.65, 0.05):
        far = np.mean(impostor_dists <= th) * 100
        frr = np.mean(genuine_dists > th) * 100
        print(f"{th:<15.2f} | {far:<12.2f} | {frr:<12.2f}")
        if abs(far - frr) < best_diff:
            best_diff = abs(far - frr)
            best_th = th
    print(f"\n=> Ngưỡng tối ưu (điểm giao EER): Theta = {best_th:.2f}")


if __name__ == "__main__":
    evaluate_far_frr()