package com.phishing.module;


import java.sql.Timestamp;

public class ScanHistory {

    private int id;
    private String scannedUrl;
    private String status;
    private int riskScore;
    private String detectionReasons;
    private Timestamp scanDate;

    public int getId() {
        return id;
    }

    public void setId(int id) {
        this.id = id;
    }

    public String getScannedUrl() {
        return scannedUrl;
    }

    public void setScannedUrl(String scannedUrl) {
        this.scannedUrl = scannedUrl;
    }

    public String getStatus() {
        return status;
    }

    public void setStatus(String status) {
        this.status = status;
    }

    public int getRiskScore() {
        return riskScore;
    }

    public void setRiskScore(int riskScore) {
        this.riskScore = riskScore;
    }

    public String getDetectionReasons() {
        return detectionReasons;
    }

    public void setDetectionReasons(String detectionReasons) {
        this.detectionReasons = detectionReasons;
    }

    public Timestamp getScanDate() {
        return scanDate;
    }

    public void setScanDate(Timestamp scanDate) {
        this.scanDate = scanDate;
    }

	@Override
	public String toString() {
		return "ScanHistory [id=" + id + ", scannedUrl=" + scannedUrl + ", status=" + status + ", riskScore="
				+ riskScore + ", detectionReasons=" + detectionReasons + ", scanDate=" + scanDate + "]";
	}
}
