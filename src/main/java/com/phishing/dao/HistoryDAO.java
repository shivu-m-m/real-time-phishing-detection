package com.phishing.dao;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;

import com.phishing.module.ScanHistory;

public class HistoryDAO {

    // CREATE: Insert scan result
    public void insertScanResult(String url, String status,
                                 int riskScore, String reasons) {

        String sql = "INSERT INTO scan_history "
                   + "(scannedURL, status, riskScore, detectionReasone) "
                   + "VALUES (?, ?, ?, ?)";

        try (Connection connection = new DBConnection().getConnection();
             PreparedStatement ps = connection.prepareStatement(sql)) {

            ps.setString(1, url);
            ps.setString(2, status);
            ps.setInt(3, riskScore);
            ps.setString(4, reasons);

            int rows = ps.executeUpdate();

            if (rows > 0) {
                System.out.println("Scan Result Saved Successfully!");
            }

        } catch (ClassNotFoundException | SQLException e) {
            e.printStackTrace();
        }
    }

    // READ: Retrieve all scan history
    public List<ScanHistory> getAllScanHistory() throws Exception {

        List<ScanHistory> historyList = new ArrayList<>();

        String sql = "SELECT * FROM scan_history ORDER BY id DESC";

        try (Connection con = new DBConnection().getConnection();
             PreparedStatement ps = con.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {

            while (rs.next()) {

                ScanHistory history = new ScanHistory();

                history.setId(rs.getInt("id"));
                history.setScannedUrl(rs.getString("scannedURL"));
                history.setStatus(rs.getString("status"));
                history.setRiskScore(rs.getInt("riskScore"));
                history.setDetectionReasons(
                    rs.getString("detectionReasone")
                );
                history.setScanDate(rs.getTimestamp("scanDate"));

                historyList.add(history);
            }
        }

        return historyList;
    }
}