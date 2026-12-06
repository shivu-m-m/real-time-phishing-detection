package com.phishing.service;

import java.io.File;
import java.util.Random;

import weka.classifiers.Evaluation;
import weka.classifiers.trees.RandomForest;
import weka.core.Attribute;
import weka.core.Instances;
import weka.core.SerializationHelper;
import weka.core.converters.ConverterUtils.DataSource;

public class WekaModelTrainer {
    public static void main(String[] args) {
        try {
            if (args.length < 2) {
                throw new IllegalArgumentException(
                        "Usage: WekaModelTrainer <dataset.arff> <output.model>");
            }

            Instances dataset = new DataSource(args[0]).getDataSet();
            if (dataset.numInstances() < 10 || dataset.numAttributes() < 2) {
                throw new IllegalArgumentException("Dataset is too small or has no feature columns");
            }
            dataset.setClassIndex(dataset.numAttributes() - 1);
            Attribute classAttribute = dataset.classAttribute();
            if (!classAttribute.isNominal() || classAttribute.numValues() != 2) {
                throw new IllegalArgumentException("Final attribute must be a two-class nominal label");
            }

            int smallestClass = Integer.MAX_VALUE;
            int[] classCounts = dataset.attributeStats(dataset.classIndex()).nominalCounts;
            for (int count : classCounts) {
                if (count < 2) {
                    throw new IllegalArgumentException("At least two examples per class are required");
                }
                smallestClass = Math.min(smallestClass, count);
            }

            if (smallestClass < 100) {
                System.err.println("WARNING: only " + smallestClass
                        + " examples in the smallest class; evaluation will be unreliable.");
            }

            // Stratified 80/20 holdout evaluation; avoid expensive 10-fold training
            // on the full PhiUSIIL dataset.
            Instances shuffled = new Instances(dataset);
            shuffled.randomize(new Random(42));
            shuffled.stratify(5);
            Instances training = shuffled.trainCV(5, 0);
            Instances test = shuffled.testCV(5, 0);

            RandomForest forest = new RandomForest();
            forest.setNumIterations(100);
            forest.setSeed(42);
            forest.buildClassifier(training);

            Evaluation evaluation = new Evaluation(training);
            evaluation.evaluateModel(forest, test);
            System.out.println("Held-out test rows: " + test.numInstances());
            System.out.println(evaluation.toSummaryString());
            System.out.println(evaluation.toClassDetailsString());
            System.out.println(evaluation.toMatrixString());

            // Train the deployed model on all labeled rows after reporting holdout metrics.
            forest.buildClassifier(dataset);
            SerializationHelper.write(args[1], forest);
            System.out.println("Final model trained on " + dataset.numInstances() + " rows.");
            System.out.println("Model saved: " + new File(args[1]).getAbsolutePath());
        } catch (Exception e) {
            System.err.println("Model training failed: " + e.getMessage());
            e.printStackTrace();
            System.exit(1);
        }
    }
}