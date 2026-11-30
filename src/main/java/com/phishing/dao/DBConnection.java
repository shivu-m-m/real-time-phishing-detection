package com.phishing.dao;

import java.sql.*;

public class DBConnection {
	public Connection getConnection() throws ClassNotFoundException {
		Connection connection=null;
		
		try {
			Class.forName("com.mysql.cj.jdbc.Driver");
			connection=DriverManager.getConnection("jdbc:mysql://localhost:3306/PhishingDetection","root","Admin");
		} catch (SQLException e) {
			// TODO Auto-generated catch block
			e.printStackTrace();
		}
		return connection;
	}

}
