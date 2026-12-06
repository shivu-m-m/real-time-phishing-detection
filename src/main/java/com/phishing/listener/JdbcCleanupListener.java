package com.phishing.listener;

import com.mysql.cj.jdbc.AbandonedConnectionCleanupThread;
import jakarta.servlet.ServletContextEvent;
import jakarta.servlet.ServletContextListener;
import java.sql.Driver;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.Enumeration;

/** Releases JDBC resources owned by this web application when Tomcat reloads it. */
public final class JdbcCleanupListener implements ServletContextListener {
    @Override
    public void contextDestroyed(ServletContextEvent event) {
        ClassLoader appLoader = getClass().getClassLoader();
        Enumeration<Driver> drivers = DriverManager.getDrivers();
        while (drivers.hasMoreElements()) {
            Driver driver = drivers.nextElement();
            if (driver.getClass().getClassLoader() == appLoader) {
                try {
                    DriverManager.deregisterDriver(driver);
                } catch (SQLException e) {
                    event.getServletContext().log("Could not deregister the MySQL JDBC driver", e);
                }
            }
        }
        try {
            AbandonedConnectionCleanupThread.checkedShutdown();
        } catch (RuntimeException e) {
            event.getServletContext().log("Could not stop the MySQL cleanup thread", e);
        }
    }
}