package com.phishing.service;

import java.util.ArrayList;
import java.util.Arrays;

import weka.classifiers.Classifier;
import weka.core.Attribute;
import weka.core.DenseInstance;
import weka.core.Instance;
import weka.core.Instances;
import weka.core.SerializationHelper;

public class MLPredictionService {

    private Classifier model;
    private Instances datasetHeader;

    private int legitimateIndex = -1;
    private int phishingIndex = -1;

    // Prediction details
    private double legitimateProbability;
    private double phishingProbability;

    // ---------------------------------------
    // CONSTRUCTOR: LOAD TRAINED MODEL
    // ---------------------------------------

    public MLPredictionService(String modelPath) throws Exception {

        if (modelPath == null || modelPath.trim().isEmpty()) {
            throw new IllegalArgumentException(
                "Model path cannot be empty"
            );
        }

        Object loadedObject =
            SerializationHelper.read(modelPath);

        if (!(loadedObject instanceof Classifier)) {
            throw new IllegalArgumentException(
                "Invalid Weka classifier model"
            );
        }

        model = (Classifier) loadedObject;

        /*
         * IMPORTANT:
         * This header must match the training dataset
         * in attribute names, order, types and class values.
         */

        ArrayList<Attribute> attributes = new ArrayList<>();

        // Feature 1
        attributes.add(new Attribute("url_length"));

        // Feature 2
        attributes.add(new Attribute("dot_count"));

        // Feature 3
        attributes.add(new Attribute("hyphen_count"));

        // Feature 4
        attributes.add(new Attribute("digit_count"));

        // Feature 5
        attributes.add(new Attribute(
            "has_https",
            Arrays.asList("0", "1")
        ));

        // Feature 6
        attributes.add(new Attribute(
            "has_ip",
            Arrays.asList("0", "1")
        ));

        // Feature 7
        attributes.add(
            new Attribute("suspicious_keyword_count")
        );

        // Feature 8
        attributes.add(new Attribute("subdomain_count"));

        // Class attribute
        attributes.add(new Attribute(
            "class",
            Arrays.asList("legitimate", "phishing")
        ));

        datasetHeader = new Instances(
            "phishing_detection",
            attributes,
            0
        );

        datasetHeader.setClassIndex(
            datasetHeader.numAttributes() - 1
        );

        // Find class indexes dynamically
        Attribute classAttribute =
            datasetHeader.classAttribute();

        for (int i = 0; i < classAttribute.numValues(); i++) {

            String className =
                classAttribute.value(i).toLowerCase();

            if (className.equals("legitimate")) {
                legitimateIndex = i;
            }

            if (className.equals("phishing")) {
                phishingIndex = i;
            }
        }

        if (legitimateIndex == -1 || phishingIndex == -1) {
            throw new IllegalStateException(
                "Training classes must contain legitimate and phishing"
            );
        }

        System.out.println(
            "Random Forest Model Loaded Successfully!"
        );

        System.out.println(
            "Legitimate class index: " + legitimateIndex
        );

        System.out.println(
            "Phishing class index: " + phishingIndex
        );
    }

    // ---------------------------------------
    // PREDICT URL
    // ---------------------------------------

    public synchronized String predict(double[] features)
            throws Exception {

        if (features == null || features.length != 8) {

            throw new IllegalArgumentException(
                "Exactly 8 features are required"
            );
        }

        // Validate feature values
        for (double feature : features) {

            if (!Double.isFinite(feature) || feature < 0) {

                throw new IllegalArgumentException(
                    "Invalid feature value: " + feature
                );
            }
        }

        // Create instance
        Instance instance = new DenseInstance(
            datasetHeader.numAttributes()
        );

        instance.setDataset(datasetHeader);

        // Numeric features
        instance.setValue(0, features[0]);
        instance.setValue(1, features[1]);
        instance.setValue(2, features[2]);
        instance.setValue(3, features[3]);

        // Nominal features
        setBinaryFeature(instance, 4, features[4]);
        setBinaryFeature(instance, 5, features[5]);

        // Remaining numeric features
        instance.setValue(6, features[6]);
        instance.setValue(7, features[7]);

        // Unknown class
        instance.setMissing(
            datasetHeader.classIndex()
        );

        // Get prediction distribution
        double[] probabilities =
            model.distributionForInstance(instance);

        if (probabilities == null ||
            probabilities.length != datasetHeader.classAttribute().numValues()) {

            throw new Exception(
                "Invalid prediction probability distribution"
            );
        }

        legitimateProbability = probabilities[legitimateIndex];
        phishingProbability = probabilities[phishingIndex];

        if (!Double.isFinite(legitimateProbability) ||
            !Double.isFinite(phishingProbability)) {

            throw new Exception(
                "Invalid prediction probabilities"
            );
        }

        double totalProbability = legitimateProbability + phishingProbability;
        if (legitimateProbability < 0 || phishingProbability < 0 ||
                !Double.isFinite(totalProbability) || totalProbability <= 0) {
            throw new Exception("Invalid prediction probabilities");
        }

        // Some Weka classifiers return unnormalized distributions.
        legitimateProbability /= totalProbability;
        phishingProbability /= totalProbability;

        // Abstain when the model probability is not decisive. This is
        // especially important while the training set is small or synthetic.
        if (phishingProbability >= 0.80) {
            return "phishing";
        }
        if (phishingProbability <= 0.20) {
            return "legitimate";
        }
        return "uncertain";
    }

    // ---------------------------------------
    // SET BINARY FEATURES
    // ---------------------------------------

    private void setBinaryFeature(
            Instance instance,
            int index,
            double value) {

        if (value != 0 && value != 1) {

            throw new IllegalArgumentException(
                "Binary feature must be 0 or 1"
            );
        }

        instance.setValue(
            index,
            String.valueOf((int) value)
        );
    }

    // ---------------------------------------
    // GET PREDICTION PROBABILITIES
    // ---------------------------------------

    public synchronized double getLegitimateProbability() {
        return legitimateProbability;
    }

    public synchronized double getPhishingProbability() {
        return phishingProbability;
    }

    // ---------------------------------------
    // GET PREDICTION CONFIDENCE
    // ---------------------------------------

    public double getConfidence() {

        return Math.max(
            legitimateProbability,
            phishingProbability
        ) * 100;
    }

}
