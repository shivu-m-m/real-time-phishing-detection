package com.phishing.dao;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;

public class HistoryDAO {

    public void insertScanResult(String url, String status,
                                 int riskScore, String reasons) {

        DBConnection dbconnection = new DBConnection();

        String sql = "INSERT INTO scan_history "
                   + "(scanned_url, status, risk_score, detection_reasons) "
                   + "VALUES (?, ?, ?, ?)";

        try (Connection connection = dbconnection.getConnection();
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
}